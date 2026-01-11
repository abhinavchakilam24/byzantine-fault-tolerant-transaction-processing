package org.example.client;

import com.google.protobuf.Empty;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import org.example.pbft.grpc.*;
import org.example.security.SignatureUtil;

import java.io.*;
import java.security.PublicKey;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Manages all 10 clients as a "centralized entity"
 * This class is responsible for reading test cases, managing individual client states,
 * and dispatching requests.
 */
public class ClientManager {

    private final int N = 7;
    private final int F = 2;

    private final int BASE_PORT = 50050;

    // A map of Node ID -> gRPC stubs
    private final Map<Integer, ClientServiceGrpc.ClientServiceBlockingStub> stubs = new HashMap<>();


    private final Map<String, Client> clients = new HashMap<>();

    // Map of Node ID -> Node Public Key
    private final Map<Integer, PublicKey> nodePublicKeys = new HashMap<>();

    private final ExecutorService clientExecutor;

    // Track disabled nodes for each test set
    private final Set<Integer> disabledNodes = new HashSet<>();

    // Client reply server
    private Server clientReplyServer;
    private final int CLIENT_REPLY_PORT = 60000;

    // Track pending requests by "clientId:timestamp"
    private final Map<String, PendingRequest> pendingRequests = new ConcurrentHashMap<>();
    private final AtomicInteger pendingRequestsCount = new AtomicInteger(0);
    private final boolean interactiveMode;
    private final boolean isAttack;
    private final boolean benchmarkEnabled;
    private final Object setGateLock = new Object();
    private volatile int waitingSetId = -1;
    private volatile boolean shuttingDown = false;

    public ClientManager() {
        for (char c = 'A'; c <= 'J'; c++) {
            String clientId = String.valueOf(c);
            clients.put(clientId, new Client(clientId, this));
        }
        // Create a thread pool to run client requests in parallel
        this.clientExecutor = Executors.newFixedThreadPool(10);
        this.interactiveMode = detectInteractiveMode();

        String atk = System.getProperty("pbft.isAttack");
        if (atk == null) atk = System.getenv("PBFT_ATTACK");
        this.isAttack = atk == null || Boolean.parseBoolean(atk.trim());

        String bm = System.getProperty("isBenchmarkEnabled");
        if (bm == null) bm = System.getProperty("pbft.isBenchmarkEnabled");
        if (bm == null) bm = System.getenv("PBFT_BENCHMARK");
        this.benchmarkEnabled = bm != null && Boolean.parseBoolean(bm.trim());
    }

    private static boolean detectInteractiveMode() {
        // First check system property
        String override = System.getProperty("pbft.interactive");
        if (override != null) {
            boolean enabled = Boolean.parseBoolean(override.trim());
            System.out.println("[ClientManager] Interactive mode set via system property: " + enabled);
            return enabled;
        }

        // Then check environment variable
        override = System.getenv("PBFT_INTERACTIVE");
        if (override != null) {
            boolean enabled = Boolean.parseBoolean(override.trim());
            //System.out.println("[ClientManager] Interactive mode set via environment variable: " + enabled);
            return enabled;
        }

        // Check if console is available (this might fail in some IDEs)
        boolean hasConsole = System.console() != null;

        // Default to true (interactive) if running from IDE
        // This is a more developer-friendly default
        if (!hasConsole) {
            return true;
        }
        return true;
    }

    /**
     * Starts the gRPC server to receive replies from nodes.
     */
    public void startReplyServer() {
        try {
            this.clientReplyServer = ServerBuilder.forPort(CLIENT_REPLY_PORT)
                    .addService(new ClientReplyServiceImpl(this))
                    .build()
                    .start();

            //System.out.println("ClientManager reply server started on port " + CLIENT_REPLY_PORT);

            //shutdown hook
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
//                System.out.println("Shutting down ClientManager reply server");
                if (clientReplyServer != null) {
                    clientReplyServer.shutdown();
                }
            }));
        } catch (Exception e) {
            //System.err.println("Failed to start ClientManager reply server: " + e.getMessage());
            e.printStackTrace();
        }
    }

    /**
     * Registers a pending request that is waiting for replies.
     */
    public void registerPendingRequest(String clientId, long timestamp) {
        String key = makeRequestKey(clientId, timestamp);
        pendingRequests.computeIfAbsent(key, k -> {
            PendingRequest p = new PendingRequest(clientId, timestamp, F);
            pendingRequestsCount.incrementAndGet();
            return p;
        });
    }

    /**
     * Gets a pending request by client ID and timestamp.
     */
    public PendingRequest getPendingRequest(String clientId, long timestamp) {
        String key = makeRequestKey(clientId, timestamp);
        return pendingRequests.get(key);
    }

    /**
     * Blocks until f+1 matching replies received or timeout.
     * Returns the final reply, or null on timeout.
     * Handles timer cleanup.
     */
    public ClientReply waitForReply(String clientId, long timestamp, long timeoutMs) {
        String key = makeRequestKey(clientId, timestamp);
        PendingRequest pending = pendingRequests.get(key);

        if (pending == null) {
            //System.err.println("[ClientManager] No pending request found for " + key);
            return null;
        }

        try {
            ClientReply reply = pending.waitForResult(timeoutMs);

            ClientTimer timer = pending.getTimer();
            if (timer != null && !timer.isCancelled()) {
                //System.out.println("[ClientManager] Cleaning up timer for " + key);
                timer.cancel();
            }

            if (reply != null) {
                pendingRequests.remove(key);
                pendingRequestsCount.decrementAndGet();
            }

            return reply;
        } catch (InterruptedException e) {
            //System.err.println("[ClientManager] Interrupted while waiting for " + key);

            // Clean up timer on interruption
            ClientTimer timer = pending.getTimer();
            if (timer != null) {
                timer.cancel();
            }

            pendingRequests.remove(key);
            pendingRequestsCount.decrementAndGet();
            Thread.currentThread().interrupt();
            return null;
        }
    }

    public void removePendingRequest(String clientId, long timestamp) {
        String key = makeRequestKey(clientId, timestamp);
        PendingRequest removed = pendingRequests.remove(key);
        if (removed != null) {
            pendingRequestsCount.decrementAndGet();
        }
    }

    // Check if all requests completed
    public boolean hasPendingRequests() {
        return pendingRequestsCount.get() > 0;
    }

    // Wait for all pending requests to complete
    public void waitForAllReplies(long timeoutMs) {
        long startTime = System.currentTimeMillis();
        while (hasPendingRequests() &&
                (System.currentTimeMillis() - startTime < timeoutMs)) {
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    /**
     * Creates a unique key for a client request.
     */
    private String makeRequestKey(String clientId, long timestamp) {
        return clientId + ":" + timestamp;
    }

    /**
     * Connects to all N server nodes and loads their public keys.
     */
    public void connectToAllNodes() {
        //System.out.println("ClientManager connecting to all " + N + " nodes and loading public keys...");
        String nodePublicKeyDir = "keys" + File.separator + "node" + File.separator + "public";

        for (int i = 1; i <= N; i++) {
            try {
                String publicKeyPath = nodePublicKeyDir + File.separator + "node" + i + ".pub";
                PublicKey pubKey = SignatureUtil.loadPublicKey(publicKeyPath);
                nodePublicKeys.put(i, pubKey);
                //System.out.println("[ClientManager] Loaded public key for node " + i);
            } catch (Exception e) {
                //System.err.println("[ERROR][ClientManager] Could not load public key for node " + i + ". Error: " + e.getMessage());
            }

            // Connect gRPC Stubs
            String target = "localhost:" + (BASE_PORT + i);
            ManagedChannel channel = ManagedChannelBuilder.forTarget(target)
                    .usePlaintext()
                    .build();
            stubs.put(i, ClientServiceGrpc.newBlockingStub(channel));
        }
        //System.out.println("ClientManager connected to " + stubs.size() + " nodes and loaded " + nodePublicKeys.size() + " public keys.");
    }

    /**
     * Configures which nodes are active/inactive for a test set
     */
    private void configureNodesForTestSet(TestSet testSet) {
        System.out.println("\n[ClientManager] ========== Node Configuration ==========");
        System.out.println("[ClientManager] Test Set " + testSet.getSetNumber());
        System.out.println("[ClientManager] Live nodes: " + testSet.getLiveNodes());
        System.out.println("[ClientManager] Byzantine nodes: " + testSet.getByzantineNodes());
        System.out.println("[ClientManager] Attack configuration: " + testSet.getAttackConfig());
        System.out.println("[ClientManager] =========================================\n");

        for (int nodeId = 1; nodeId <= N; nodeId++) {
            if (!testSet.getLiveNodes().contains(nodeId)) {
                disableNode(nodeId);
            } else {
                enableNode(nodeId);
            }
        }

        if (isAttack) {
            for (Integer nodeId : testSet.getByzantineNodes()) {
                configureByzantineNode(nodeId, testSet.getAttackConfig());
            }
        }

        for (Integer nodeId : testSet.getLiveNodes()) {
            if (!testSet.getByzantineNodes().contains(nodeId)) {
                configureHonestNode(nodeId);
            }
        }
    }

    private void enableNode(int nodeId) {
        disabledNodes.remove(nodeId);
    }

    private void disableNode(int nodeId) {
        disabledNodes.add(nodeId);
    }

    private void configureHonestNode(int nodeId) {
        //System.out.println("[ClientManager] Configuring node " + nodeId + " as HONEST");
        // Attacks are applied via runtime/attacks.txt and take effect on reset.
        // Honest nodes are simply excluded from the byzantine set written to attacks.txt
        // and will therefore run without any attack behavior after the global reset.
    }

    /**
     * Configure a node to behave Byzantine with specified attacks
     */
    private void configureByzantineNode(int nodeId, AttackConfiguration attackConfig) {
        System.out.println("[ClientManager] Configuring node " + nodeId + " as BYZANTINE");

        for (Attack attack : attackConfig.getAttacks()) {
            System.out.println("[ClientManager]   - Attack: " + attack);

            if (attack instanceof SignAttack) {
                // Server will corrupt locally generated signatures when enabled via runtime/attacks.txt
                System.out.println("[ClientManager]     Signature corruption ENABLED (server will alter signature bytes)");
            } else if (attack instanceof CrashAttack) {
                // Server will ACK but ignore processing (simulated crash) when enabled
                System.out.println("[ClientManager]     Crash behavior ENABLED (server will ignore PBFT processing)");
            } else if (attack instanceof TimeAttack) {
                // Server will delay outbound node-to-node messages (default ~300ms)
                System.out.println("[ClientManager]     Timing delay ENABLED for outbound node messages");
            } else if (attack instanceof DarkAttack darkAttack) {
                // Server will drop outbound messages to the listed target nodes
                System.out.println("[ClientManager]     Dark targets: " + darkAttack.getTargetNodes());
            } else if (attack instanceof EquivocationAttack equivAttack) {
                // Server (when leader) will send different PrePrepare digests per targeted peer
                System.out.println("[ClientManager]     Equivocation targets: " + equivAttack.getTargetNodes());
            }
        }
    }

    /**
     * Reads the test case file and processes it set by set.
     */
    public void runTestCases(String csvFilePath) {
        try (BufferedReader br = new BufferedReader(new FileReader(csvFilePath))) {
            String line;
            TestSet currentSet = null;

            // Skip header line
            br.readLine();

            while ((line = br.readLine()) != null) {
                String[] values = line.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", -1);

                // Check if this is a new set
                if (values[0] != null && !values[0].trim().isEmpty()) {
                    // Process previous set if it exists
                    if (currentSet != null) {
                        processTestSet(currentSet);
                    }

                    // Start new set
                    int setId = Integer.parseInt(values[0].trim().replace("\"", ""));
                    currentSet = new TestSet(setId);

                    // Parse live nodes (column 3)
                    if (values.length > 2 && values[2] != null && !values[2].trim().isEmpty()) {
                        Set<Integer> liveNodes = parseNodeList(values[2].trim());
                        currentSet.setLiveNodes(liveNodes);
                    }

                    // Parse Byzantine nodes (column 4)
                    if (values.length > 3 && values[3] != null && !values[3].trim().isEmpty()) {
                        Set<Integer> byzantineNodes = parseNodeList(values[3].trim());
                        currentSet.setByzantineNodes(byzantineNodes);
                    }

                    // Parse attack configuration (column 5)
                    if (values.length > 4 && values[4] != null && !values[4].trim().isEmpty()) {
                        String rawAttackStr = values[4].trim();
                        System.out.println("[DEBUG] Raw attack string from CSV: '" + rawAttackStr + "'");
                        AttackConfiguration attackConfig = parseAttackConfiguration(rawAttackStr);
                        currentSet.setAttackConfiguration(attackConfig);
                        System.out.println("[DEBUG] Parsed attack configuration: " + attackConfig);
                    }
                }

                // Parse transaction (column 2)
                if (currentSet != null && values.length > 1 && values[1] != null && !values[1].trim().isEmpty()) {
                    Transaction tx = parseTransaction(values[1].trim());
                    if (tx != null) {
                        currentSet.addTransaction(tx);
                    }
                }
            }

            // Process the last set
            if (currentSet != null) {
                processTestSet(currentSet);
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    /**
     * Parse a single transaction from CSV format
     * Format: "(A, B, 3)" for transfer or "(A)" for balance
     */
    private Transaction parseTransaction(String txStr) {
        txStr = txStr.trim().replace("(", "").replace(")", "").replace("\"", "");
        String[] txParts = txStr.split(",\\s*");

        try {
            if (txParts.length == 3) {
                // Transfer transaction: (sender, receiver, amount)
                String sender = txParts[0].trim();
                String receiver = txParts[1].trim();
                long amount = Long.parseLong(txParts[2].trim());

                return Transaction.newBuilder()
                        .setType(Transaction.TxType.TRANSFER)
                        .setSenderId(sender)
                        .setReceiverId(receiver)
                        .setAmount(amount)
                        .build();
            } else if (txParts.length == 1) {
                // Balance transaction: (accountId)
                String sender = txParts[0].trim();
                return Transaction.newBuilder()
                        .setType(Transaction.TxType.BALANCE)
                        .setSenderId(sender)
                        .build();
            }
        } catch (Exception e) {
            //System.err.println("[ClientManager] Failed to parse transaction: " + txStr);
            e.printStackTrace();
        }

        return null;
    }

    /**
     * Parse node list from CSV format: [n0, n1, n2, n3, n4, n5, n6]
     */
    private Set<Integer> parseNodeList(String nodeListStr) {
        Set<Integer> nodes = new HashSet<>();

        // First, remove the outer quotes if present
        nodeListStr = nodeListStr.replace("\"", "").trim();

        // Then remove the square brackets
        nodeListStr = nodeListStr.replace("[", "").replace("]", "").trim();

        // If empty after cleaning, return empty set
        if (nodeListStr.isEmpty()) {
            //System.out.println("[DEBUG] Empty node list parsed");
            return nodes;
        }

        // Split by comma and optional spaces
        String[] nodeStrs = nodeListStr.split(",\\s*");

        for (String nodeStr : nodeStrs) {
            nodeStr = nodeStr.trim();

            // Skip if doesn't start with 'n'
            if (!nodeStr.startsWith("n")) {
                //System.err.println("[ClientManager] Skipping invalid node format: " + nodeStr);
                continue;
            }

            try {
                // Extract the number after 'n'
                int nodeId = Integer.parseInt(nodeStr.substring(1));

                // Validate range [1..N]
                if (nodeId >= 1 && nodeId <= N) {
                    nodes.add(nodeId);
                    //System.out.println("[DEBUG] Added node " + nodeId + " to set");
                }
            } catch (NumberFormatException e) {
                //System.err.println("[ClientManager] Failed to parse node number from: " + nodeStr);
            }
        }

        //System.out.println("[DEBUG] Final parsed node set: " + nodes);
        return nodes;
    }

    /**
     * Process a single test set with node configuration
     */
    private void processTestSet(TestSet testSet) throws Exception {
        if (testSet.getSetNumber() > 1) {
            System.out.println("\n[ClientManager] ✔ Finished processing Test Set " + (testSet.getSetNumber() - 1) + ".");
            waitForAllReplies(5000);
            System.out.println("[ClientManager] All replies received from Test Set " + (testSet.getSetNumber() - 1) + ".");
            for (Client c : clients.values()) {
                c.resetTimestamp();
            }
        }

        // Wait for user to press enter
        waitForTestSetStart(testSet.getSetNumber());

        // Configure nodes for this test set (enable/disable for client side, record attack intent)
        configureNodesForTestSet(testSet);

        // Reset ALL nodes FIRST to guarantee a clean slate (clears any stale attack state)
        Empty resetRequest = Empty.newBuilder().build();
        int resetCount = 0;

        for (int nodeId = 1; nodeId <= N; nodeId++) {
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub == null) continue;
            try {
                stub.reset(resetRequest);
                resetCount++;
            } catch (Exception e) {
                System.err.println("Failed to reset node " + nodeId + ": " + e.getMessage());
            }
        }

        System.out.println("[ClientManager] Successfully reset " + resetCount + " nodes.");

        // Small delay to ensure reset completes
        Thread.sleep(500);

        // Push per-set configuration to all nodes via gRPC (AFTER reset)
        sendLiveNodesConfig(testSet.getLiveNodes());
        sendAttackConfig(testSet.getByzantineNodes(), testSet.getAttackConfig());

        // Execute transactions
//        System.out.println("[ClientManager] Starting " + testSet.getTransactions().size() +
//                " transactions for Test Set " + testSet.getSetNumber() + "...");

        List<Runnable> tasks = new ArrayList<>();

        for (Transaction tx : testSet.getTransactions()) {
            Client client = clients.get(tx.senderId());
            if (client == null) {
                System.err.println("No client found for ID: " + tx.senderId());
                continue;
            }

            tasks.add(() -> {
                if (tx.type() == Transaction.TxType.TRANSFER) {
                    client.sendTransferRequest(tx.receiverId(), tx.amount());
                } else {
                    client.sendBalanceRequest();
                }
            });
        }

        // Submit all tasks and wait for them to complete (simulating closed-loop)
        List<Future<?>> futures = new ArrayList<>();
        for (Runnable task : tasks) {
            futures.add(clientExecutor.submit(task));
        }
        for (Future<?> f : futures) {
            try {
                f.get();
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                //System.err.println("[ClientManager] Client task interrupted: " + ie.getMessage());
            } catch (java.util.concurrent.ExecutionException ee) {
                //System.err.println("[ClientManager] Client task failed: " + ee.getCause());
                // Continue waiting for remaining tasks; do not halt the system
            }
        }

        System.out.println("[ClientManager] ✔ Test Set " + testSet.getSetNumber() +
                " execution complete (waiting for replies).");

        disabledNodes.clear();
    }

    private void sendLiveNodesConfig(Set<Integer> liveNodes) {
        org.example.pbft.grpc.ConfigureLiveNodesRequest req = org.example.pbft.grpc.ConfigureLiveNodesRequest
                .newBuilder()
                .addAllLiveNodeIds(liveNodes.stream().sorted().collect(java.util.stream.Collectors.toList()))
                .build();
        int ok = 0;
        for (int nodeId = 1; nodeId <= N; nodeId++) {
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub == null) continue;
            try {
                stub.configureLiveNodes(req);
                ok++;
            } catch (Exception e) {
                System.err.println("[ClientManager] Failed to configure live nodes on node " + nodeId + ": " + e.getMessage());
            }
        }
        //System.out.println("[ClientManager] Pushed live-nodes config to " + ok + " nodes: " + liveNodes);
    }

    private void sendAttackConfig(Set<Integer> byzantineNodes, AttackConfiguration attackConfig) {
        String spec = isAttack ? attackConfigToString(attackConfig) : "";
        org.example.pbft.grpc.ConfigureAttacksRequest req = org.example.pbft.grpc.ConfigureAttacksRequest
                .newBuilder()
                .setEnabled(isAttack)
                .addAllByzantineNodeIds(byzantineNodes.stream().sorted().collect(java.util.stream.Collectors.toList()))
                .setAttacksSpec(spec)
                .build();
        int ok = 0;
        for (int nodeId = 1; nodeId <= N; nodeId++) {
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub == null) continue;
            try {
                stub.configureAttacks(req);
                ok++;
            } catch (Exception e) {
                System.err.println("[ClientManager] Failed to configure attacks on node " + nodeId + ": " + e.getMessage());
            }
        }
        //System.out.println("[ClientManager] Pushed attack config to " + ok + " nodes: enabled=" + isAttack + ", byzantine=" + byzantineNodes + ", attacks=\"" + spec + "\"");
    }

    private String attackConfigToString(AttackConfiguration config) {
        java.util.List<String> parts = new java.util.ArrayList<>();
        for (Attack a : config.getAttacks()) {
            if (a instanceof DarkAttack) {
                java.util.Set<Integer> t = ((DarkAttack) a).getTargetNodes();
                String s = t.stream().sorted().map(i -> "n" + i).collect(java.util.stream.Collectors.joining(","));
                parts.add("dark(" + s + ")");
            } else if (a instanceof EquivocationAttack) {
                java.util.Set<Integer> t = ((EquivocationAttack) a).getTargetNodes();
                String s = t.stream().sorted().map(i -> "n" + i).collect(java.util.stream.Collectors.joining(","));
                parts.add("equivocation(" + s + ")");
            } else {
                parts.add(a.getType());
            }
        }
        return String.join("; ", parts);
    }


    /**
     * Provides the public key for a given server node ID.
     * @param nodeId The ID of the node (1-7).
     * @return The PublicKey, or null if not found/loaded.
     */
    public PublicKey getNodePublicKey(int nodeId) {
        return nodePublicKeys.get(nodeId);
    }

    private void waitForTestSetStart(int setId) {

        synchronized (setGateLock) {
            waitingSetId = setId;
            System.out.println("\n=======================================================");
            System.out.println("           TEST SET " + setId + " READY TO START");
            System.out.println("=======================================================");
            System.out.println("Press ENTER to begin...");

            while (!shuttingDown && waitingSetId == setId) {
                try {
                    setGateLock.wait();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    public boolean resumePendingTestSet() {
        synchronized (setGateLock) {
            if (waitingSetId == -1) {
                return false;
            }
            int setId = waitingSetId;
            waitingSetId = -1;
            setGateLock.notifyAll();
            System.out.println("\n[ClientManager] ✓ Starting Test Set " + setId + "...\n");
            return true;
        }
    }

    private void releaseWaitingSetIfNeeded() {
        synchronized (setGateLock) {
            if (waitingSetId != -1) {
                waitingSetId = -1;
                setGateLock.notifyAll();
            }
        }
    }

    /**
     * Provides a node's gRPC stub to a client.
     */
    public ClientServiceGrpc.ClientServiceBlockingStub getStub(int nodeId) {
        if (disabledNodes.contains(nodeId)) {
            return null; // Node is disabled
        }
        return stubs.get(nodeId);
    }

    /**
     * Provides all stubs for a client to multicast.
     */
    public List<ClientServiceGrpc.ClientServiceBlockingStub> getAllStubs() {
        List<ClientServiceGrpc.ClientServiceBlockingStub> activeStubs = new ArrayList<>();
        for (Map.Entry<Integer, ClientServiceGrpc.ClientServiceBlockingStub> entry : stubs.entrySet()) {
            if (!disabledNodes.contains(entry.getKey())) {
                activeStubs.add(entry.getValue());
            }
        }
        return activeStubs;
    }

    /**
     * Provides all stubs in a map (NodeID -> Stub) for targeted calls.
     */
    public Map<Integer, ClientServiceGrpc.ClientServiceBlockingStub> getStubs() {
        return new HashMap<>(stubs);
    }

    public int getF() {
        return F;
    }

    public int getN() {
        return N;
    }

    public boolean isBenchmarkMode() { return benchmarkEnabled; }


    public static void main(String[] args) {
        ClientManager manager = new ClientManager();

        // Start reply server BEFORE connecting to nodes
        manager.startReplyServer();
        manager.connectToAllNodes();

        if (manager.isBenchmarkMode()) {
            manager.runSmallBankBenchmark();
            return;
        }

        if (args.length < 1) {
            System.err.println("Usage: java org.example.client.ClientManager <path_to_test_case.csv>");
            System.exit(1);
        }

        // Start test cases in a BACKGROUND thread
        Thread testThread = new Thread(() -> {
            manager.runTestCases(args[0]);
            System.out.println("\n[SYSTEM] All test cases processed.");
            //System.out.println("[SYSTEM] Waiting for final replies...");
            manager.waitForAllReplies(3000);
            //System.out.println("[SYSTEM] Test execution complete. You can continue querying or type 'quit' to exit.\n");
        });
        testThread.setDaemon(false); // Changed: Allow this thread to keep JVM alive
        testThread.start();

        if (!manager.interactiveMode) {
            System.out.println("[SYSTEM] Running in non-interactive mode. Waiting for test completion...");
            try {
                testThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            manager.shutdown();
            return;
        }

        System.out.println("\n==============================================");
        System.out.println("       Interactive CLI - Available Commands");
        System.out.println("==============================================");
        System.out.println("  db                - Show datastore for all nodes");
        System.out.println("  log               - Show request log for all nodes");
        System.out.println("  status <seqNum>   - Show status across all nodes (e.g., status 1)");
        System.out.println("  view              - Show all new-view messages");
        System.out.println("  checkpoint        - Show checkpoints and proofs for all nodes");
        System.out.println("  help              - Show this help message");
        System.out.println("  next              - Start the next queued test set");
        System.out.println("  quit              - Exit");
        System.out.println("==============================================");
        System.out.println("Press ENTER (or type 'next') to start test sets.");
        System.out.println("==============================================\n");

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));
        while (!manager.shuttingDown) {
            System.out.print("> ");
            System.out.flush();

            String line = null;
            try {
                line = reader.readLine();
            } catch (IOException e) {
                System.err.println("\nError reading input: " + e.getMessage());
                System.err.println("If running via Gradle, make sure your build.gradle has:");
                System.err.println("  standardInput = System.in");
                System.err.println("Or run directly with: java -cp ... org.example.client.ClientManager <csv>");
                break;
            }

            if (line == null) {
                System.out.println("\nReceived EOF (no input available).");
                System.out.println("This usually means System.in is not connected.");
                System.out.println("If using Gradle, add to build.gradle:");
                System.out.println("  tasks.register('runClient', JavaExec) {");
                System.out.println("    standardInput = System.in");
                System.out.println("  }");
                break;
            }

            line = line.trim();

            // Empty line or "next" triggers next test set
            if (line.isEmpty() || line.equalsIgnoreCase("next") || line.equalsIgnoreCase("continue")) {
                if (!manager.resumePendingTestSet()) {
                    System.out.println("[ClientManager] No test set waiting. Type 'help' for commands.");
                }
                continue;
            }

            // Split command and arguments
            String[] parts = line.split("\\s+");
            String command = parts[0].toLowerCase();

            try {
                switch (command) {
                    case "db":
                        manager.printDB();
                        break;

                    case "log":
                        manager.printLog();
                        break;

                    case "status":
                        if (parts.length < 2) {
                            System.err.println("Usage: status <sequenceNumber>");
                            System.err.println("Example: status 1");
                            break;
                        }
                        long seqNum = Long.parseLong(parts[1]);
                        if (seqNum < 0) {
                            System.err.println("Invalid sequence number. Must be >= 0");
                            break;
                        }
                        manager.printStatus(seqNum);
                        break;

                    case "view":
                        manager.printView();
                        break;

                    case "checkpoint":
                        manager.printCheckpoint();
                        break;

                    case "quit":
                    case "exit":
                        System.out.println("Shutting down...");
                        manager.shutdown();
                        return;

                    case "help":
                        System.out.println("\nAvailable Commands:");
                        System.out.println("  db                - Show datastore for all nodes");
                        System.out.println("  log               - Show request log for all nodes");
                        System.out.println("  status <seqNum>   - Show status across all nodes");
                        System.out.println("  view              - Show all new-view messages");
                        System.out.println("  checkpoint        - Show checkpoints and proofs for all nodes");
                        System.out.println("  next              - Start the next queued test set");
                        System.out.println("  help              - Show this help message");
                        System.out.println("  quit              - Exit\n");
                        break;

                    default:
                        System.err.println("Unknown command: '" + command + "'");
                        System.err.println("Type 'help' for available commands or 'quit' to exit");
                }
            } catch (NumberFormatException e) {
                System.err.println("Error: Invalid number format - " + e.getMessage());
                System.err.println("Please enter a valid number");
            } catch (Exception e) {
                System.err.println("Error executing command: " + e.getMessage());
                e.printStackTrace();
            }
        }

        // Cleanup - wait for test thread to complete
        System.out.println("\n[SYSTEM] Waiting for test execution to complete...");
        try {
            testThread.join(10000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        manager.shutdown();
    }

    /**
     * Gracefully shuts down the client manager and all its resources.
     */
    private void shutdown() {
        System.out.println("Shutting down client manager.");
        shuttingDown = true;
        releaseWaitingSetIfNeeded();

        // Shutdown executor service
        clientExecutor.shutdown();
        try {
            if (!clientExecutor.awaitTermination(5, TimeUnit.SECONDS)) {
                clientExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            clientExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }

        // Shutdown reply server
        if (clientReplyServer != null) {
            clientReplyServer.shutdown();
            try {
                if (!clientReplyServer.awaitTermination(5, TimeUnit.SECONDS)) {
                    clientReplyServer.shutdownNow();
                }
            } catch (InterruptedException e) {
                clientReplyServer.shutdownNow();
                Thread.currentThread().interrupt();
            }
        }

        System.out.println("Client manager shutdown complete.");
        System.exit(0); // Force exit
    }

    // ===== SmallBank Benchmark (behind benchmarkEnabled flag) =====
    private enum SbOp {
        SB_BALANCE,
        SB_DEPOSIT_CHECKING,
        SB_TRANSACT_SAVINGS,
        SB_WRITE_CHECK,
        SB_SEND_PAYMENT,
        SB_AMALGAMATE
    }

    private static class Percentile {
        static double p(java.util.List<Long> ns, double q) {
            if (ns.isEmpty()) return 0.0;
            java.util.List<Long> c = new java.util.ArrayList<>(ns);
            java.util.Collections.sort(c);
            int idx = Math.min(c.size() - 1, Math.max(0, (int) Math.round(q * (c.size() - 1))));
            return c.get(idx) / 1_000_000.0;
        }
        static double mean(java.util.List<Long> ns) {
            if (ns.isEmpty()) return 0.0;
            long s = 0; for (long x : ns) s += x; return (s / (double) ns.size()) / 1_000_000.0;
        }
    }

    private long propLong(String key, long def) {
        String v = System.getProperty(key);
        if (v == null) v = System.getenv(key.toUpperCase().replace('.', '_'));
        try { return v != null ? Long.parseLong(v.trim()) : def; } catch (Exception e) { return def; }
    }
    private int propInt(String key, int def) { return (int) propLong(key, def); }
    private boolean propBool(String key, boolean def) {
        String v = System.getProperty(key);
        if (v == null) v = System.getenv(key.toUpperCase().replace('.', '_'));
        return v != null ? Boolean.parseBoolean(v.trim()) : def;
    }
    private String propStr(String key, String def) {
        String v = System.getProperty(key);
        if (v == null) v = System.getenv(key.toUpperCase().replace('.', '_'));
        return v != null ? v : def;
    }

    private void runSmallBankBenchmark() {
        if (!benchmarkEnabled) {
            System.err.println("[ClientManager] Benchmark mode not enabled; aborting.");
            return;
        }

        int threads = propInt("sb.threads", 10);
        long warmupSec = propLong("sb.warmupSeconds", 5);
        long runSec = propLong("sb.durationSeconds", 30);
        long cooldownSec = propLong("sb.cooldownSeconds", 5);
        long seed = propLong("sb.seed", 42);
        double targetOps = 0.0; try { targetOps = Double.parseDouble(propStr("sb.targetOpsPerSec", "0")); } catch (Exception ignored) {}
        String mix = propStr("sb.mix", "balance=0.2,deposit_checking=0.2,transact_savings=0.2,write_check=0.1,send_payment=0.2,amalgamate=0.1");
        long maxAmount = propLong("sb.maxAmount", 5);

        System.out.println("[ClientManager] ===== SmallBank BENCHMARK =====");
        System.out.println("threads=" + threads + ", warmup=" + warmupSec + "s, run=" + runSec + "s, cooldown=" + cooldownSec + "s, seed=" + seed);
        System.out.println("targetOpsPerSec=" + targetOps + ", mix=" + mix + ", maxAmount=" + maxAmount);

        try {
            System.out.println("[ClientManager] Resetting ALL nodes for benchmark...");
            com.google.protobuf.Empty resetRequest = com.google.protobuf.Empty.newBuilder().build();
            int resetCount = 0;
            for (int nodeId = 1; nodeId <= N; nodeId++) {
                ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
                if (stub == null) continue;
                try { stub.reset(resetRequest); resetCount++; } catch (Exception e) { System.err.println("Failed to reset node " + nodeId + ": " + e.getMessage()); }
            }
            System.out.println("[ClientManager] Successfully reset " + resetCount + " nodes.");
            Thread.sleep(500);
            java.util.Set<Integer> all = new java.util.HashSet<>(); for (int i = 1; i <= N; i++) all.add(i);
            sendLiveNodesConfig(all);
            sendAttackConfig(java.util.Collections.emptySet(), new AttackConfiguration());
        } catch (Exception e) { e.printStackTrace(); }

        java.util.Map<SbOp, Double> weights = new java.util.EnumMap<>(SbOp.class);
        weights.put(SbOp.SB_BALANCE, 0.2);
        weights.put(SbOp.SB_DEPOSIT_CHECKING, 0.2);
        weights.put(SbOp.SB_TRANSACT_SAVINGS, 0.2);
        weights.put(SbOp.SB_WRITE_CHECK, 0.1);
        weights.put(SbOp.SB_SEND_PAYMENT, 0.2);
        weights.put(SbOp.SB_AMALGAMATE, 0.1);
        try {
            for (String part : mix.split(",")) {
                String[] kv = part.trim().split("=");
                if (kv.length == 2) {
                    String k = kv[0].trim(); double v = Double.parseDouble(kv[1].trim());
                    switch (k) {
                        case "balance" -> weights.put(SbOp.SB_BALANCE, v);
                        case "deposit_checking" -> weights.put(SbOp.SB_DEPOSIT_CHECKING, v);
                        case "transact_savings" -> weights.put(SbOp.SB_TRANSACT_SAVINGS, v);
                        case "write_check" -> weights.put(SbOp.SB_WRITE_CHECK, v);
                        case "send_payment" -> weights.put(SbOp.SB_SEND_PAYMENT, v);
                        case "amalgamate" -> weights.put(SbOp.SB_AMALGAMATE, v);
                    }
                }
            }
        } catch (Exception ignored) {}

        java.util.List<java.util.Map.Entry<SbOp, Double>> dist = new java.util.ArrayList<>(weights.entrySet());
        dist.sort((a, b) -> a.getKey().ordinal() - b.getKey().ordinal());
        double totalW = dist.stream().mapToDouble(java.util.Map.Entry::getValue).sum();
        double[] cum = new double[dist.size()];
        double acc = 0; for (int i = 0; i < dist.size(); i++) { acc += dist.get(i).getValue() / totalW; cum[i] = acc; }

        java.util.List<String> accounts = clients.keySet().stream().sorted().collect(java.util.stream.Collectors.toList());
        java.util.Map<SbOp, java.util.List<Long>> latNs = new java.util.EnumMap<>(SbOp.class);
        for (SbOp op : SbOp.values()) latNs.put(op, java.util.Collections.synchronizedList(new java.util.ArrayList<>()));
        java.util.concurrent.atomic.AtomicInteger totalOps = new java.util.concurrent.atomic.AtomicInteger(0);

        java.util.concurrent.ExecutorService exec = java.util.concurrent.Executors.newFixedThreadPool(threads);
        java.util.Random rnd = new java.util.Random(seed);

        long t0 = System.currentTimeMillis();
        long warmupEnd = t0 + warmupSec * 1000L;
        long runEnd = warmupEnd + runSec * 1000L;
        long coolEnd = runEnd + cooldownSec * 1000L;

        double perThreadRate = targetOps > 0 ? (targetOps / threads) : 0;
        final long nanosPerOp = perThreadRate > 0 ? (long) (1_000_000_000L / perThreadRate) : 0L;

        java.util.List<java.util.concurrent.Future<?>> futures = new java.util.ArrayList<>();
        for (int ti = 0; ti < threads; ti++) {
            futures.add(exec.submit(() -> {
                java.util.Random r = new java.util.Random(seed ^ Thread.currentThread().getId());
                long nextDeadline = System.nanoTime();
                while (System.currentTimeMillis() < coolEnd) {
                    if (nanosPerOp > 0) {
                        long now = System.nanoTime();
                        if (now < nextDeadline) {
                            try { java.util.concurrent.TimeUnit.NANOSECONDS.sleep(nextDeadline - now); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
                        }
                        nextDeadline += nanosPerOp;
                    }

                    double u = r.nextDouble(); SbOp op = dist.get(dist.size() - 1).getKey();
                    for (int i = 0; i < cum.length; i++) { if (u <= cum[i]) { op = dist.get(i).getKey(); break; } }

                    String a = accounts.get(r.nextInt(accounts.size()));
                    String b = accounts.get(r.nextInt(accounts.size()));
                    while (b.equals(a) && accounts.size() > 1) b = accounts.get(r.nextInt(accounts.size()));
                    long amt = 1 + r.nextInt((int) Math.max(1, maxAmount));

                    long startNs = System.nanoTime();
                    try {
                        Client c = clients.get(a);
                        switch (op) {
                            case SB_BALANCE -> c.sendSmallBankBalanceRequest();
                            case SB_DEPOSIT_CHECKING -> c.sendSmallBankWriteRequest(c.buildSbDepositChecking(a, amt));
                            case SB_TRANSACT_SAVINGS -> c.sendSmallBankWriteRequest(c.buildSbTransactSavings(a, r.nextBoolean() ? amt : -amt));
                            case SB_WRITE_CHECK -> c.sendSmallBankWriteRequest(c.buildSbWriteCheck(a, amt));
                            case SB_SEND_PAYMENT -> c.sendSmallBankWriteRequest(c.buildSbSendPayment(a, b, amt));
                            case SB_AMALGAMATE -> c.sendSmallBankWriteRequest(c.buildSbAmalgamate(a, b));
                        }
                    } catch (Exception ignored) {}
                    long endNs = System.nanoTime();

                    long nowMs = System.currentTimeMillis();
                    if (nowMs >= warmupEnd && nowMs < runEnd) {
                        latNs.get(op).add(endNs - startNs);
                        totalOps.incrementAndGet();
                    }
                }
            }));
        }

        for (java.util.concurrent.Future<?> f : futures) { try { f.get(); } catch (Exception ignored) {} }
        exec.shutdown();

        double runSeconds = runSec;
        double throughput = totalOps.get() / runSeconds;
        System.out.println("[BENCH] Total ops in measured window: " + totalOps.get());
        System.out.println("[BENCH] Throughput: " + String.format(java.util.Locale.US, "%.1f ops/s", throughput));

        // Print per-op latency stats to console
        System.out.println("[BENCH] Latency results per operation (milliseconds)");
        for (SbOp op : SbOp.values()) {
            java.util.List<Long> ns = latNs.get(op);
            double mean = Percentile.mean(ns);
            double p50 = Percentile.p(ns, 0.50);
            double p95 = Percentile.p(ns, 0.95);
            double p99 = Percentile.p(ns, 0.99);
            System.out.printf(Locale.US,
                    "[BENCH] %-18s count=%-6d mean=%7.3f p50=%7.3f p95=%7.3f p99=%7.3f%n",
                    op.name(), ns.size(), mean, p50, p95, p99);
        }

        String out = "persistent_storage/sb_metrics_" + System.currentTimeMillis() + ".csv";
        try (java.io.BufferedWriter w = new java.io.BufferedWriter(new java.io.FileWriter(out))) {
            w.write("op,count,mean_ms,p50_ms,p95_ms,p99_ms\n");
            for (SbOp op : SbOp.values()) {
                java.util.List<Long> ns = latNs.get(op);
                double mean = Percentile.mean(ns);
                double p50 = Percentile.p(ns, 0.50);
                double p95 = Percentile.p(ns, 0.95);
                double p99 = Percentile.p(ns, 0.99);
                w.write(op.name() + "," + ns.size() + "," + String.format(java.util.Locale.US, "%.3f,%.3f,%.3f,%.3f", mean, p50, p95, p99) + "\n");
            }
            w.flush();
            System.out.println("[BENCH] Wrote metrics to " + out);
        } catch (java.io.IOException e) {
            System.err.println("[BENCH] Failed to write metrics: " + e.getMessage());
        }
    }

    /**
     * Parse attack configuration from CSV format
     * Format: "sign", "crash", "dark(n1,n2)", "time", "equivocation(n1,n2)"
     * Multiple attacks separated by semicolon: "time; dark(n2)"
     */
    private AttackConfiguration parseAttackConfiguration(String attackStr) {
        AttackConfiguration config = new AttackConfiguration();

        if (attackStr == null || attackStr.trim().isEmpty()) {
            return config;
        }

        // Remove quotes and square brackets
        attackStr = attackStr.replace("\"", "")
                .replace("[", "")
                .replace("]", "")
                .trim();

        // Check if it's empty after removing brackets
        if (attackStr.isEmpty()) {
            return config;
        }

        // Split by semicolon
        String[] attacks = attackStr.split(";");

        for (String attack : attacks) {
            attack = attack.trim();

            if (attack.equals("sign")) {
                config.addAttack(new SignAttack());
            } else if (attack.equals("crash")) {
                config.addAttack(new CrashAttack());
            } else if (attack.equals("time")) {
                config.addAttack(new TimeAttack());
            } else if (attack.startsWith("dark(")) {
                // Parse dark(n1, n2, ...)
                Set<Integer> targets = parseTargetNodes(attack, "dark");
                config.addAttack(new DarkAttack(targets));
            } else if (attack.startsWith("equivocation(")) {
                // Parse equivocation(n1, n2, ...)
                Set<Integer> targets = parseTargetNodes(attack, "equivocation");
                config.addAttack(new EquivocationAttack(targets));
            } else if (!attack.isEmpty()) {
                System.err.println("[ClientManager] Unknown attack type: " + attack);
            }
        }

        return config;
    }

    /**
     * Parse target nodes from attack string like "dark(n1, n2)" or "equivocation(n1, n2)"
     */
    private Set<Integer> parseTargetNodes(String attackStr, String attackType) {
        Set<Integer> targets = new HashSet<>();

        // Extract content between parentheses
        int start = attackStr.indexOf('(');
        int end = attackStr.lastIndexOf(')');

        if (start != -1 && end != -1 && end > start) {
            String nodeList = attackStr.substring(start + 1, end);
            String[] nodes = nodeList.split(",");

            for (String node : nodes) {
                node = node.trim();
                if (node.startsWith("n")) {
                    try {
                        int raw = Integer.parseInt(node.substring(1));
                        // Strictly accept 1-based indices [n1..nN]
                        if (raw >= 1 && raw <= N) {
                            targets.add(raw);
                        } else {
                            System.err.println("[ClientManager] Invalid node in " + attackType + ": " + node + " (expected 1.." + N + ")");
                        }
                    } catch (NumberFormatException e) {
                        System.err.println("[ClientManager] Invalid node in " + attackType + ": " + node);
                    }
                }
            }
        }

        return targets;
    }


    public void printDB() {
        System.out.println("\n================================== Datastore ====================================");
        char[] clientsOrder = new char[] {'A','B','C','D','E','F','G','H','I','J'};
        // Fetch all DB responses first
        Map<Integer, Map<String, Long>> all = new java.util.LinkedHashMap<>();
        for (int nodeId = 1; nodeId <= N; nodeId++) {
            Map<String, Long> map = new java.util.HashMap<>();
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub != null) {
                try {
                    DBResponse resp = stub.printDB(PrintRequest.newBuilder().setNodeId(nodeId).build());
                    map.putAll(resp.getBalancesMap());
                } catch (Exception e) {
                    // leave map empty to indicate missing
                }
            }
            all.put(nodeId, map);
        }

        StringBuilder header = new StringBuilder();
        header.append(String.format("%-8s", "Node"));
        for (char c : clientsOrder) {
            header.append(String.format("%8s", c));
        }
        System.out.println(header);
        System.out.println("--------------------------------------------------------------------------------------");
        for (int nodeId = 1; nodeId <= N; nodeId++) {
            StringBuilder row = new StringBuilder();
            row.append(String.format("%-8s", "n" + nodeId));
            Map<String, Long> map = all.get(nodeId);
            for (char c : clientsOrder) {
                Long v = (map != null) ? map.get(String.valueOf(c)) : null;
                row.append(String.format("%8s", v == null ? "-" : String.valueOf(v)));
            }
            System.out.println(row);
        }
        System.out.println("==========================================================\n");
    }

    public void printLog() {
        System.out.println("\n==================== Request Log (All Nodes) ====================");

        for (int nodeId = 1; nodeId <= N; nodeId++) {
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub == null) {
                System.err.println("--- Node " + nodeId + ": No connection ---");
                continue;
            }

            PrintRequest request = PrintRequest.newBuilder()
                    .setNodeId(nodeId)
                    .build();

            try {
                LogResponse response = stub.printLog(request);

                System.out.println("\n--- Node " + nodeId + " ---");
                if (response.getEntriesCount() == 0) {
                    System.out.println("  (empty log)");
                } else {
                    String hdr = String.format("  %-14s | %-70s | %-8s", "Seq(View)", "Details", "Status");
                    System.out.println(hdr);
                    System.out.println("  " + "-".repeat(14) + "-+-" + "-".repeat(70) + "-+-" + "-".repeat(8));
                    for (LogEntry entry : response.getEntriesList()) {
                        String details = entry.getTransactionInfo();
                        String viewStr = "-";
                        int idx = details.indexOf(" view=");
                        if (idx >= 0) {
                            int start = idx + 6;
                            int end = details.indexOf(' ', start);
                            if (end < 0) end = details.length();
                            viewStr = details.substring(start, end).trim();
                        }
                        String seq = entry.getSequenceNumber() + " [v=" + viewStr + "]";
                        if (details.length() > 70) details = details.substring(0, 67) + "...";
                        String status = entry.getStatus();
                        System.out.printf("  %-14s | %-70s | %-8s%n", seq, details, status);
                    }
                }
            } catch (Exception e) {
                System.err.println("--- Node " + nodeId + ": ERROR - " + e.getMessage() + " ---");
            }
        }

        System.out.println("\n===============================================================\n");
    }

    public void printStatus(long sequenceNumber) {
        System.out.println("\n--- Status for Seq " + sequenceNumber + " ---");

        for (Map.Entry<Integer, ClientServiceGrpc.ClientServiceBlockingStub> entry : stubs.entrySet()) {
            int nodeId = entry.getKey();
            PrintStatusRequest request = PrintStatusRequest.newBuilder()
                    .setSequenceNumber(sequenceNumber)
                    .build();

            try {
                StatusResponse response = entry.getValue().printStatus(request);
                System.out.println("Node " + nodeId + ": " + response.getStatus());
            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": ERROR - " + e.getMessage());
            }
        }
        System.out.println("-----------------------------------\n");
    }

    public void printView() {
        System.out.println("\n==================== New-View Messages ====================");

        boolean foundAny = false;
        for (Map.Entry<Integer, ClientServiceGrpc.ClientServiceBlockingStub> entry : stubs.entrySet()) {
            int nodeId = entry.getKey();
            PrintRequest request = PrintRequest.newBuilder()
                    .setNodeId(nodeId)
                    .build();

            try {
                ViewResponse response = entry.getValue().printView(request);

                if (response.getNewViewMessagesCount() > 0) {
                    foundAny = true;
                    System.out.println("\nNode " + nodeId + ":");
                    for (NewViewMessage msg : response.getNewViewMessagesList()) {
                        System.out.println("  NewView V=" + msg.getNewView());
                        // VC senders
                        java.util.List<Integer> senders = new java.util.ArrayList<>();
                        for (ViewChangeMessage vc : msg.getViewChangeMessagesList()) {
                            senders.add(vc.getReplicaId() + 1);
                        }
                        System.out.println("    VC senders (" + senders.size() + "): " + senders);
                        // Checkpoint certificates attached to View-Change messages
                        boolean anyCkpt = false;
                        for (ViewChangeMessage vc : msg.getViewChangeMessagesList()) {
                            if (vc.hasStableCheckpoint()) {
                                anyCkpt = true;
                                CheckpointCertificate c = vc.getStableCheckpoint();
                                String dhex = bytesToHex(c.getStateDigest().toByteArray());
                                String d12 = dhex.length() > 12 ? dhex.substring(0, 12) : dhex;
                                java.util.List<Integer> proofIds = new java.util.ArrayList<>();
                                for (CheckpointMessage cm : c.getProofsList()) {
                                    proofIds.add(cm.getReplicaId());
                                }
                                System.out.println("    VC n" + vc.getReplicaId() + " stable_ckpt: seq=" + c.getSequenceNumber() +
                                        ", proofs=" + c.getProofsCount() + ", digest=" + d12 + ", proof_ids=" + proofIds);
                            }
                        }
                        if (!anyCkpt) {
                            System.out.println("    (no stable checkpoints attached in VC messages)");
                        }
                        // PrePrepare details
                        if (msg.getPrePrepareMessagesCount() == 0) {
                            System.out.println("    (no PrePrepare messages)");
                        } else {
                            System.out.println("    PrePrepares:");
                            for (PrePrepareMessage pp : msg.getPrePrepareMessagesList()) {
                                long seq = pp.getSequenceNumber();
                                String ts = "-";
                                String tx = "NO-OP";
                                if (pp.hasRequest() && pp.getRequest().getRequestTypeCase() != ClientRequest.RequestTypeCase.REQUESTTYPE_NOT_SET) {
                                    ClientRequest req = pp.getRequest();
                                    ts = String.valueOf(req.getTimestamp());
                                    if (req.hasTransfer()) {
                                        tx = req.getTransfer().getSenderId() + " -> " + req.getTransfer().getReceiverId() + " (" + req.getTransfer().getAmount() + ")";
                                    } else if (req.hasBalance()) {
                                        tx = "Balance(" + req.getBalance().getAccountId() + ")";
                                    }
                                }
                                String dig = bytesToHex(pp.getRequestDigest().toByteArray());
                                String dig10 = dig.length() > 12 ? dig.substring(0, 12) : dig;
                                System.out.printf("      seq=%-4d ts=%-13s digest=%-12s | %s%n", seq, ts, dig10, tx);
                            }
                        }
                    }
                }
            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": ERROR - " + e.getMessage());
            }
        }

        if (!foundAny) {
            System.out.println("(No new-view messages found)");
        }

        System.out.println("===========================================================\n");
    }

    public void printCheckpoint() {
        System.out.println("\n==================== Checkpoints ====================");
        for (int nodeId = 1; nodeId <= N; nodeId++) {
            ClientServiceGrpc.ClientServiceBlockingStub stub = stubs.get(nodeId);
            if (stub == null) {
                System.err.println("--- Node " + nodeId + ": No connection ---");
                continue;
            }
            try {
                PrintRequest req = PrintRequest.newBuilder().setNodeId(nodeId).build();
                CheckpointResponse resp = stub.printCheckpoint(req);
                System.out.println("\nNode " + nodeId + ": Last Stable Checkpoint:");
                if (resp.getLastStableSequenceNumber() > 0 && resp.getLastStableDigest() != null && resp.getLastStableDigest() != com.google.protobuf.ByteString.EMPTY) {
                    String dhex = bytesToHex(resp.getLastStableDigest().toByteArray());
                    String d8 = dhex.length() > 8 ? dhex.substring(0, 8) : dhex;
                    System.out.println("  - seq=" + resp.getLastStableSequenceNumber() + ", digest=" + d8);
                } else {
                    System.out.println("  - (none)");
                }

                if (resp.getEntriesCount() == 0) {
                    System.out.println("  (no checkpoint proofs)");
                    continue;
                }

                java.util.List<CheckpointEntry> entries = new java.util.ArrayList<>(resp.getEntriesList());
                entries.sort((a, b) -> {
                    int c = Long.compare(a.getSequenceNumber(), b.getSequenceNumber());
                    if (c != 0) return c;
                    String da = bytesToHex(a.getStateDigest().toByteArray());
                    String db = bytesToHex(b.getStateDigest().toByteArray());
                    return da.compareTo(db);
                });
                long stableSeq = resp.getLastStableSequenceNumber();
                com.google.protobuf.ByteString stableDig = resp.getLastStableDigest();
                for (CheckpointEntry e : entries) {
                    String dhex = bytesToHex(e.getStateDigest().toByteArray());
                    String d8 = dhex.length() > 8 ? dhex.substring(0, 8) : dhex;
                    boolean isStable = (stableSeq > 0 && e.getSequenceNumber() == stableSeq && stableDig != null && stableDig.equals(e.getStateDigest()));
                    String mark = isStable ? " [STABLE]" : "";
                    System.out.println("  seq=" + e.getSequenceNumber() + ", digest=" + d8 + ", proofs=" + e.getProofsCount() + mark);
                    if (e.getProofsCount() > 0) {
                        java.util.List<CheckpointMessage> proofs = new java.util.ArrayList<>(e.getProofsList());
                        proofs.sort(java.util.Comparator.comparingInt(CheckpointMessage::getReplicaId));
                        StringBuilder sb = new StringBuilder();
                        sb.append("    proofs: ");
                        boolean first = true;
                        for (CheckpointMessage cm : proofs) {
                            String shex = bytesToHex(cm.getSignature().toByteArray());
                            String s8 = shex.length() > 8 ? shex.substring(0, 8) : shex;
                            if (!first) sb.append(", ");
                            sb.append("n").append(cm.getReplicaId()).append(":sig=").append(s8);
                            first = false;
                        }
                        System.out.println(sb);
                    }
                }
            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": ERROR - " + e.getMessage());
            }
        }
        System.out.println("===========================================================\n");
    }

    private static String bytesToHex(byte[] bytes) {
        char[] hexArray = "0123456789abcdef".toCharArray();
        char[] hexChars = new char[bytes.length * 2];
        for (int j = 0; j < bytes.length; j++) {
            int v = bytes[j] & 0xFF;
            hexChars[j * 2] = hexArray[v >>> 4];
            hexChars[j * 2 + 1] = hexArray[v & 0x0F];
        }
        return new String(hexChars);
    }

        private record Transaction(TxType type, String senderId, String receiverId, long amount) {
            enum TxType {TRANSFER, BALANCE}

        public static Builder newBuilder() {
            return new Builder();
        }

            static class Builder {
                private TxType type;
                private String senderId;
                private String receiverId;
                private long amount;

                public Builder setType(TxType type) {
                    this.type = type;
                    return this;
                }

                public Builder setSenderId(String senderId) {
                    this.senderId = senderId;
                    return this;
                }

                public Builder setReceiverId(String receiverId) {
                    this.receiverId = receiverId;
                    return this;
                }

                public Builder setAmount(long amount) {
                    this.amount = amount;
                    return this;
                }

                public Transaction build() {
                    return new Transaction(type, senderId, receiverId, amount);
                }
            }
        }

    // Class to represent Byzantine attack configuration
    private static class AttackConfiguration {
        private final List<Attack> attacks;

        public AttackConfiguration() {
            this.attacks = new ArrayList<>();
        }

        public void addAttack(Attack attack) {
            attacks.add(attack);
        }

        public List<Attack> getAttacks() {
            return attacks;
        }

        @Override
        public String toString() {
            if (attacks.isEmpty()) {
                return "NoAttacks";
            }
            // Use StringBuilder for better performance
            StringBuilder sb = new StringBuilder();
            sb.append("[");
            for (int i = 0; i < attacks.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(attacks.get(i).toString());
            }
            sb.append("]");
            return sb.toString();
        }
    }

    // Individual attack types
    private static abstract class Attack {
        protected final String type;

        public Attack(String type) {
            this.type = type;
        }

        public String getType() {
            return type;
        }
    }

    private static class SignAttack extends Attack {
        public SignAttack() {
            super("sign");
        }

        @Override
        public String toString() {
            return "SignAttack";
        }
    }

    private static class CrashAttack extends Attack {
        public CrashAttack() {
            super("crash");
        }

        @Override
        public String toString() {
            return "CrashAttack";
        }
    }

    private static class TimeAttack extends Attack {
        public TimeAttack() {
            super("time");
        }

        @Override
        public String toString() {
            return "TimeAttack";
        }
    }

    private static class DarkAttack extends Attack {
        private final Set<Integer> targetNodes;

        public DarkAttack(Set<Integer> targets) {
            super("dark");
            this.targetNodes = new HashSet<>(targets);
        }

        public Set<Integer> getTargetNodes() {
            return targetNodes;
        }

        @Override
        public String toString() {
            return "DarkAttack(targets=" + targetNodes + ")";
        }
    }

    private static class EquivocationAttack extends Attack {
        private final Set<Integer> targetNodes;

        public EquivocationAttack(Set<Integer> targets) {
            super("equivocation");
            this.targetNodes = new HashSet<>(targets);
        }

        public Set<Integer> getTargetNodes() {
            return targetNodes;
        }

        @Override
        public String toString() {
            return "EquivocationAttack(targets=" + targetNodes + ")";

        }

    }
    private static class TestSet {
        private final int setNumber;
        private final List<Transaction> transactions;
        private final Set<Integer> liveNodes;
        private final Set<Integer> byzantineNodes;
        private final AttackConfiguration attackConfig;

        public TestSet(int setNumber) {
            this.setNumber = setNumber;
            this.transactions = new ArrayList<>();
            this.liveNodes = new HashSet<>();
            this.byzantineNodes = new HashSet<>();
            this.attackConfig = new AttackConfiguration();
        }

        public void addTransaction(Transaction tx) {
            transactions.add(tx);
        }

        public void setLiveNodes(Set<Integer> nodes) {
            liveNodes.clear();
            liveNodes.addAll(nodes);
        }

        public void setByzantineNodes(Set<Integer> nodes) {
            byzantineNodes.clear();
            byzantineNodes.addAll(nodes);
        }

        public void setAttackConfiguration(AttackConfiguration config) {
            this.attackConfig.getAttacks().clear();
            this.attackConfig.getAttacks().addAll(config.getAttacks());
        }

        public int getSetNumber() {
            return setNumber;
        }

        public List<Transaction> getTransactions() {
            return transactions;
        }

        public Set<Integer> getLiveNodes() {
            return liveNodes;
        }

        public Set<Integer> getByzantineNodes() {
            return byzantineNodes;
        }

        public AttackConfiguration getAttackConfig() {
            return attackConfig;
        }
    }
}