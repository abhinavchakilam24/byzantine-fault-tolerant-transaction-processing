package org.example.server;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import org.example.pbft.grpc.*;
import org.example.security.SignatureUtil;

import java.util.*;
import java.util.concurrent.TimeUnit;

import java.io.File;
import java.security.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

public class Node {

    private final int nodeId;
    private final int n; // Total number of nodes in the system
    private final int f; // Maximum number of faulty nodes the system can tolerate

    // Core PBFT State Variables
    private final ReentrantLock stateLock = new ReentrantLock();
    private long currentView;
    private long lastSequenceNumber;
    private long lastExecutedSeq;
    private final StateMachine stateMachine;
    private final TimerManager timerManager;
    private final Map<ViewSeq, RequestState> requestLog; // Logs messages - (view, sequence)

    private final List<NewViewMessage> newViewMessages;
    // Accumulates all NEW-VIEW messages across resets for global history
    private final List<NewViewMessage> allNewViewMessages;

    // Key: "clientId:timestamp" -> sequence number assigned
    private final Map<String, Long> processedClientRequests;
    // Track client requests received by backups that have not yet been executed
    private final java.util.Set<String> pendingClientRequests;
    private final Map<String, ClientRequest> pendingClientRequestBodies;

    // View change state tracking
    private final Map<Long, Set<ViewChangeMessage>> viewChangeMessages; // view -> set of view-change messages
    private volatile boolean viewChangeInProgress = false;
    private volatile long targetView = 0;
    private volatile boolean activeForSet = true;

    // Track known per-view sequence range so logs can print all seqs (including holes)
    private final Map<Long, Long> viewMinSeq;
    private final Map<Long, Long> viewMaxSeq;

    // Attack configuration (per set)
    private volatile boolean attackEnabled = false;
    private volatile boolean attackCrash = false;
    private volatile boolean attackSign = false;
    private volatile boolean attackTime = false;
    private volatile boolean attackEquivocation = false;
    private volatile boolean attackOmission = false; // not responding: skip outbound sends
    private final java.util.Set<Integer> attackDarkTargets = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.Set<Integer> attackEquivTargets = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private volatile long attackDelayMs = 100L;


    // Peer Communication
    private final Map<Integer, String> peerAddresses;
    private final Map<Integer, NodeServiceGrpc.NodeServiceBlockingStub> peerStubs;

    // Key management
    private final PrivateKey privateKey; // This node's own private key
    private final Map<Integer, PublicKey> nodePublicKeys; // Map of All nodes' public keys
    private final Map<String, PublicKey> clientPublicKeys; // Map of Client ID -> Public Key

    private final boolean checkpointEnabled;
    private final int checkpointInterval;
    private volatile long lastStableCheckpointSeq;
    private volatile ByteString lastStableCheckpointDigest;
    private final Map<Long, Map<ByteString, Map<Integer, CheckpointMessage>>> checkpointProofs;
    // Benchmark feature flag
    private final boolean isBenchmarkEnabled;

    // Define key directory paths
    private static final String NODE_PRIVATE_KEY_DIR = "keys" + File.separator + "node" + File.separator + "private";
    private static final String NODE_PUBLIC_KEY_DIR = "keys" + File.separator + "node" + File.separator + "public";
    private static final String CLIENT_PUBLIC_KEY_DIR = "keys" + File.separator + "client" + File.separator + "public";

    public Node(int nodeId, int n, int f, Map<Integer, String> peerAddresses) {
        this.nodeId = nodeId;
        this.n = n;
        this.f = f;
        this.peerAddresses = peerAddresses;
        this.peerStubs = new ConcurrentHashMap<>();
        //Can change to normal hashmaps
        this.nodePublicKeys = new ConcurrentHashMap<>();
        this.clientPublicKeys = new ConcurrentHashMap<>();

        boolean cp = true;
        String p = System.getProperty("isCheckpointEnabled");
        if (p == null) p = System.getProperty("pbft.isCheckpointEnabled");
        if (p == null) p = System.getenv("PBFT_CHECKPOINT");
        if (p != null) cp = Boolean.parseBoolean(p.trim());
        this.checkpointEnabled = cp;
        int ci = 3;
        String cs = System.getProperty("pbft.checkpointInterval");
        if (cs == null) cs = System.getenv("PBFT_CHECKPOINT_INTERVAL");
        if (cs != null) { try { ci = Integer.parseInt(cs.trim()); } catch (Exception ignored) {} }
        this.checkpointInterval = ci;
        this.lastStableCheckpointSeq = 0L;
        this.lastStableCheckpointDigest = null;
        this.checkpointProofs = new ConcurrentHashMap<>();
        boolean bm = false;
        String bmProp = System.getProperty("isBenchmarkEnabled");
        if (bmProp == null) bmProp = System.getProperty("pbft.isBenchmarkEnabled");
        if (bmProp == null) bmProp = System.getenv("PBFT_BENCHMARK");
        if (bmProp != null) {
            try { bm = Boolean.parseBoolean(bmProp.trim()); } catch (Exception ignored) {}
        }
        this.isBenchmarkEnabled = bm;
        this.viewMinSeq = new ConcurrentHashMap<>();
        this.viewMaxSeq = new ConcurrentHashMap<>();

        // Load this node's private key
        try {
            String privateKeyPath = NODE_PRIVATE_KEY_DIR + File.separator + "node" + this.nodeId + ".key";
            this.privateKey = SignatureUtil.loadPrivateKey(privateKeyPath);
            System.out.println("Node " + nodeId + " loaded its private key from: " + privateKeyPath);
        } catch (Exception e) {
            System.err.println("FATAL: Node " + nodeId + " could not load its private key.");
            throw new RuntimeException(e);
        }

        // Load all nodes' public keys
        try {
            for (int i = 1; i <= n; i++) {
                String publicKeyPath = NODE_PUBLIC_KEY_DIR + File.separator + "node" + i + ".pub";
                PublicKey pubKey = SignatureUtil.loadPublicKey(publicKeyPath);
                this.nodePublicKeys.put(i, pubKey);
            }
            System.out.println("Node " + nodeId + " loaded all " + nodePublicKeys.size() + " node public keys from: " + NODE_PUBLIC_KEY_DIR);
        } catch (Exception e) {
            System.err.println("FATAL: Node " + nodeId + " could not load all node public keys.");
            throw new RuntimeException(e);
        }

        // Load all client public keys
        try {
            for (char c = 'A'; c <= 'J'; c++) {
                String clientId = String.valueOf(c);
                String publicKeyPath = CLIENT_PUBLIC_KEY_DIR + File.separator + clientId + ".pub";
                PublicKey pubKey = SignatureUtil.loadPublicKey(publicKeyPath);
                this.clientPublicKeys.put(clientId, pubKey);
            }
            System.out.println("Node " + nodeId + " loaded all " + clientPublicKeys.size() + " client public keys from: " + CLIENT_PUBLIC_KEY_DIR);
        } catch (Exception e) {
            System.err.println("FATAL: Node " + nodeId + " could not load all client public keys.");
            throw new RuntimeException(e);
        }

        // Initialize state containers
        this.stateMachine = new StateMachine(this.nodeId);
        this.timerManager = new TimerManager(this, nodeId);
        this.requestLog = new ConcurrentHashMap<>();
        this.newViewMessages = new ArrayList<>();
        this.allNewViewMessages = new ArrayList<>();
        this.viewChangeMessages = new ConcurrentHashMap<>();
        this.processedClientRequests = new ConcurrentHashMap<>();
        this.pendingClientRequests = java.util.concurrent.ConcurrentHashMap.newKeySet();
        this.pendingClientRequestBodies = new ConcurrentHashMap<>();
        resetState(); // Set the initial state for the first run
    }

    // Composite key to track per-view, per-sequence log entries
        private record ViewSeq(long view, long seq) {
        @Override
        public boolean equals(Object o) {
                if (this == o) return true;
                if (!(o instanceof ViewSeq vs)) return false;
                return view == vs.view && seq == vs.seq;
            }
    }

    private ViewSeq key(long view, long seq) { return new ViewSeq(view, seq); }
    private RequestState getState(long view, long seq) { return requestLog.get(key(view, seq)); }
    private boolean hasState(long view, long seq) { return requestLog.containsKey(key(view, seq)); }
    // MUST be called with stateLock held
    private RequestState getBestForSeqUnsafe(long seq) {
        RequestState best = null;
        int bestOrd = -1;
        boolean bestHasReq = false;
        boolean bestHasDig = false;
        long bestView = -1;
        for (Map.Entry<ViewSeq, RequestState> e : requestLog.entrySet()) {
            if (e.getKey().seq != seq) continue;
            RequestState rs = e.getValue();
            if (rs == null) continue;
            int ord = (rs.getStatus() != null) ? rs.getStatus().ordinal() : -1;
            boolean hasReq = (rs.getRequest() != null && rs.getRequest() != ClientRequest.getDefaultInstance());
            boolean hasDig = (rs.getRequestDigest() != null);
            if (ord > bestOrd
                || (ord == bestOrd && hasReq && !bestHasReq)
                || (ord == bestOrd && hasReq == bestHasReq && hasDig && !bestHasDig)
                || (ord == bestOrd && hasReq == bestHasReq && hasDig == bestHasDig && e.getKey().view > bestView)) {
                best = rs;
                bestOrd = ord;
                bestHasReq = hasReq;
                bestHasDig = hasDig;
                bestView = e.getKey().view;
            }
        }
        return best;
    }

    // Attempt to execute as many consecutive committed requests as possible starting from lastExecutedSeq+1.
    private void tryExecuteInOrderUnsafe() {
        while (true) {
            long next = lastExecutedSeq + 1;
            RequestState rs = getBestForSeqUnsafe(next);
            if (rs == null) {
                break; // nothing at next
            }
            if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                break; // not yet committed
            }
            // Ensure we have request content or it's a NO-OP
            ClientRequest req = rs.getRequest();
            if (req == null || req == ClientRequest.getDefaultInstance()) {
                maybeBackfillFromDigest(rs);
                req = rs.getRequest();
                if (req == null || req == ClientRequest.getDefaultInstance()) {
                    ByteString nullDigest = ByteString.copyFrom(computeDigest(ClientRequest.getDefaultInstance()));
                    ByteString d = rs.getRequestDigest();
                    // If digest is unknown OR it's a non-NOOP digest without content, we must wait
                    if (d == null || !d.equals(nullDigest)) {
                        // Missing non-NOOP request content, cannot execute next yet
                        break;
                    }
                }
            }
            // Execute this next sequence
            long before = lastExecutedSeq;
            execute(next);
            // If execute() did not advance the pointer, avoid a tight loop; wait for more data
            if (lastExecutedSeq == before) {
                break;
            }
            // loop to attempt the following one
        }
    }

    // Safe wrapper for tryExecuteInOrderUnsafe when not holding the lock.
    private void tryExecuteInOrder() {
        stateLock.lock();
        try {
            tryExecuteInOrderUnsafe();
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Resets the node's entire state to prepare for a new test case set.
     */
    public void resetState() {
        stateLock.lock();
        try {
            // Start with view 1, so leader is 1
            this.currentView = 1;
            this.lastSequenceNumber = 0;
            this.lastExecutedSeq = 0;
            this.requestLog.clear();
            this.processedClientRequests.clear();
            this.pendingClientRequests.clear();
            this.pendingClientRequestBodies.clear();
            this.stateMachine.reset();
            this.newViewMessages.clear();
            this.allNewViewMessages.clear();
            this.viewChangeMessages.clear();
            this.viewChangeInProgress = false;
            this.targetView = 0;
            // Reset checkpoint-related state
            this.lastStableCheckpointSeq = 0L;
            this.lastStableCheckpointDigest = null;
            this.checkpointProofs.clear();
            this.viewMinSeq.clear();
            this.viewMaxSeq.clear();

            // Shutdown and recreate timer manager
            if (timerManager != null) {
                timerManager.reset();
            }

            // Clear any previous-SET attack behavior to avoid carry-over
            this.attackEnabled = false;
            this.attackCrash = false;
            this.attackSign = false;
            this.attackTime = false;
            this.attackEquivocation = false;
            this.attackOmission = false;
            this.attackDarkTargets.clear();
            this.attackEquivTargets.clear();

            // Default to active until ClientManager pushes the next set's live-nodes config
            this.activeForSet = true;

            System.out.println("Node " + nodeId + " state has been reset (View " + currentView + ").");
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Establishes gRPC connections (stubs) to all other nodes in the system.
     */
    public void connectToPeers() {
        for (Map.Entry<Integer, String> entry : peerAddresses.entrySet()) {
            int peerId = entry.getKey();
            if (peerId == this.nodeId) continue; // A node doesn't connect to itself

            ManagedChannel channel = ManagedChannelBuilder.forTarget(entry.getValue())
                    .usePlaintext()
                    .build();
            peerStubs.put(peerId, NodeServiceGrpc.newBlockingStub(channel));
        }
        System.out.println("Node " + nodeId + " has established connections to its peers.");
    }


    public ClientReply handleSubmitTransfer(ClientRequest request) {
        System.out.println("[DEBUG][Node " + nodeId + "][handleSubmitTransfer] Received request from client " + request.getClientId());

        String clientId = request.getClientId();
        PublicKey clientKey = clientPublicKeys.get(clientId);
        if (clientKey == null) {
            System.err.println("Node " + nodeId + ": Discarding request. Unknown client ID: " + clientId);
            return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Unknown client").build();
        }
        String dataToVerify = clientId + ":" + request.getTimestamp();
        byte[] signature = request.getSignature().toByteArray();
        if (!SignatureUtil.verify(clientKey, dataToVerify.getBytes(), signature)) {
            System.err.println("Node " + nodeId + ": *** POTENTIAL CLIENT FAULT DETECTED ***");
            System.err.println("Node " + nodeId + ": Discarding request from client " + clientId + ". INVALID SIGNATURE.");
            return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Invalid signature").build();
        }
        System.out.println("Node " + nodeId + ": Client " + clientId + " signature VERIFIED.");

        if (request.hasTransfer()) {
            String senderId = request.getTransfer().getSenderId();
            if (!clientId.equals(senderId)) {
                System.err.println("Node " + nodeId + ": Discarding request. Sender mismatch: client=" + clientId + ", sender=" + senderId);
                return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Sender mismatch").build();
            }
        }

        // Check for duplicate request
        String requestKey = clientId + ":" + request.getTimestamp();
        stateLock.lock();
        try {
            Long existingSeq = processedClientRequests.get(requestKey);
            if (existingSeq != null) {
                System.out.println("Node " + nodeId + ": DUPLICATE request from " + clientId +
                        " (timestamp=" + request.getTimestamp() +
                        "). Already processed at seq=" + existingSeq);
                // Backfill placeholder if we executed from proofs earlier without the full request
                RequestState rs = getBestForSeqUnsafe(existingSeq);
                if (rs != null && (rs.getRequest() == null || rs.getRequest() == ClientRequest.getDefaultInstance())) {
                    rs.fillRequestIfMissing(request);
                    System.out.println("Node " + nodeId + ": Backfilled request for seq=" + existingSeq + " from duplicate client submission");
                }
                return ClientReply.newBuilder()
                        .setSuccess(true)
                        .setView(currentView)
                        .build();
            }
        } finally {
            stateLock.unlock();
        }

        if (!isLeader()) {
            // If a view-change is in progress, keep the timer for the target view; otherwise current view
            long v = viewChangeInProgress ? targetView : currentView;
            timerManager.ensureViewTimer(v);
            pendingClientRequests.add(requestKey);
            pendingClientRequestBodies.put(requestKey, request);
        }

        // Forward or process
        if (isLeader()) {
            System.out.println("Node " + nodeId + " (Leader) received a verified transfer request from " + clientId + ". Initiating consensus.");

            // If crashed leader, ACK but don't start consensus
            if (attackEnabled && attackCrash) {
                System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] CRASH: Leader received request but NOT starting consensus");
                // Just return ACK without processing
            } else {
                startConsensus(request);
            }
        } else {
            System.out.println("Node " + nodeId + " (Backup) received verified request from " + clientId + ". Forwarding to leader " + getLeaderId() + ".");

            //If crashed backup, don't forward
            if (attackEnabled && attackCrash) {
                System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] CRASH: Backup received request but NOT forwarding");
                // Still return ACK
            } else {
                forwardRequestToLeader(request);
            }
        }

        return ClientReply.newBuilder()
                .setSuccess(true)
                .setView(currentView)
                .build();
    }

    public ClientReply handleGetBalance(ClientRequest request) {
        // Verify client signature (Existing code)
        System.out.println("[DEBUG][Node " + nodeId + "][handleGetBalance] Received balance request from client " + request.getClientId());

        String clientId = request.getClientId();
        PublicKey clientKey = clientPublicKeys.get(clientId);
        if (clientKey == null) {
            System.err.println("Node " + nodeId + ": Discarding balance request. Unknown client ID: " + clientId);
            return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Unknown client").build();
        }
        String dataToVerify = clientId + ":" + request.getTimestamp();
        byte[] clientSignatureBytes = request.getSignature().toByteArray(); // Renamed for clarity
        if (!SignatureUtil.verify(clientKey, dataToVerify.getBytes(), clientSignatureBytes)) {
            System.err.println("Node " + nodeId + ": *** POTENTIAL CLIENT FAULT DETECTED ***");
            System.err.println("Node " + nodeId + ": Discarding balance request from client " + clientId + ". INVALID SIGNATURE.");
            return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Invalid signature").build();
        }
        System.out.println("Node " + nodeId + ": Client " + clientId + " (balance req) signature VERIFIED.");

        // Process read-only request (Existing code)
        String accountIdToCheck;
        if (isBenchmarkEnabled && request.hasSbBalance()) {
            accountIdToCheck = request.getSbBalance().getAccountId();
            System.out.println("Node " + nodeId + " processing verified read-only SB balance request for " + accountIdToCheck);
        } else {
            System.out.println("Node " + nodeId + " processing verified read-only balance request for " + request.getBalance().getAccountId());
            BalanceRequest balanceReq = request.getBalance();
            accountIdToCheck = balanceReq.getAccountId();
        }
        if (!clientId.equals(accountIdToCheck)) {
            System.err.println("Node " + nodeId + ": Discarding balance request. Account mismatch: client=" + clientId + ", account=" + accountIdToCheck);
            return ClientReply.newBuilder().setSuccess(false).setView(currentView).setErrorMessage("Account mismatch").build();
        }
        long balance = (isBenchmarkEnabled && request.hasSbBalance()) ? stateMachine.sbGetCombinedBalance(accountIdToCheck)
                                                                      : stateMachine.getBalance(accountIdToCheck);
        System.out.println("[DEBUG][Node " + nodeId + "][handleGetBalance] Balance for " + accountIdToCheck + " is " + balance);


        ClientReply.Builder replyBuilder = ClientReply.newBuilder()
                .setSuccess(true)
                .setView(currentView)
                .setBalanceAmount(balance)
                .setReplicaId(this.nodeId);

        // Client needs to verify using the same structure: view + ":" + balance
        String replyDataToSign = currentView + ":" + balance;
        byte[] replySignatureBytes = signBytes(replyDataToSign.getBytes());
        replyBuilder.setSignature(ByteString.copyFrom(replySignatureBytes));

        System.out.println("[CRYPTO][Node " + nodeId + "] Signed balance reply for client " + clientId + ". Data='" + replyDataToSign + "' Sig (first 8):" + (replySignatureBytes.length > 8 ? bytesToHex(replySignatureBytes).substring(0, 16) : bytesToHex(replySignatureBytes)) + "...");

        return replyBuilder.build();
    }

    //Core Consensus Logic

    private void startConsensus(ClientRequest request) {
        System.out.println("[DEBUG][Node " + nodeId + "][startConsensus] Starting consensus for seq=" + (lastSequenceNumber + 1) + ", view=" + currentView);
        stateLock.lock();
        try {
            // Mark request as being processed - in order to avoid duplicate requests
            String requestKey = request.getClientId() + ":" + request.getTimestamp();
            Long existingSeq = processedClientRequests.get(requestKey);
            if (existingSeq != null) {
                System.out.println("Leader " + nodeId + ": Request " + requestKey +
                        " already being processed at seq=" + existingSeq);
                return;
            }

            lastSequenceNumber++;
            long seq = lastSequenceNumber;

            //Reserve an extra sequence number for equivocation attack
            if (attackEnabled && attackEquivocation && !attackEquivTargets.isEmpty()) {
                lastSequenceNumber++;  // Reserve n+1 for equivocation targets
            }


            // Register this sequence number for the request
            processedClientRequests.put(requestKey, seq);

            byte[] digest = computeDigest(request);

            // Log before sending
            requestLog.put(key(currentView, seq), new RequestState(request, RequestStatus.PRE_PREPARED));
            System.out.println("Node " + nodeId + ": Status set to PRE-PREPARED for seq=" + seq);

            ByteString digestBS = ByteString.copyFrom(digest);
            // Record digest for this sequence
            RequestState rs0 = getState(currentView, seq);
            if (rs0 != null) { rs0.setRequestDigestIfMissing(digestBS); }
            PrePrepareMessage prePrepareMsg = PrePrepareMessage.newBuilder()
                    .setReplicaId(this.nodeId)
                    .setView(currentView)
                    .setSequenceNumber(seq)
                    .setRequestDigest(digestBS)
                    .setRequest(request)
                    .setSignature(ByteString.copyFrom(signBytes(sigPrePrepare(currentView, seq, this.nodeId, digestBS))))
                    .build();

            // Also process it locally immediately  
            handlePrePrepare(prePrepareMsg);

            System.out.println("Leader " + nodeId + " multicasting PrePrepare for seq=" + seq);
            
            // For equivocation: track which alternate sequence we create and process it once after the loop
            PrePrepareMessage altPrePrepareToProcess = null;
            
            for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
                int peerId = e.getKey();
                NodeServiceGrpc.NodeServiceBlockingStub stub = e.getValue();
                if (peerId == this.nodeId) continue;
                if (attackEnabled && attackOmission) { System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not responding with PrePrepare to peer " + peerId); continue; }
                if (shouldDropOutboundTo(peerId)) continue;
                maybeDelay();
                PrePrepareMessage out = prePrepareMsg;
                if (attackEnabled && attackEquivocation && attackEquivTargets.contains(peerId)) {
                    // For equivocation: send same request with sequence number n+1 to targets
                    long altSeq = seq + 1;
                    System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] EQUIVOCATION: sending same request with seq=" +
                            altSeq + " to peer " + peerId + " (others get seq=" + seq + ")");

                    // Track per-view range for alt sequence
                    Long minKnownV = viewMinSeq.get(currentView);
                    if (minKnownV == null) { viewMinSeq.put(currentView, 1L); }
                    Long maxKnownV = viewMaxSeq.get(currentView);
                    if (maxKnownV == null || altSeq > maxKnownV) { viewMaxSeq.put(currentView, altSeq); }

                    out = PrePrepareMessage.newBuilder()
                            .setReplicaId(this.nodeId)
                            .setView(currentView)
                            .setSequenceNumber(altSeq)  // Different sequence number
                            .setRequestDigest(digestBS)  // Same digest
                            .setRequest(request)         // Same request
                            .setSignature(ByteString.copyFrom(signBytes(sigPrePrepare(currentView, altSeq, this.nodeId, digestBS))))
                            .build();
                    
                    // Save to process after the loop
                    if (altPrePrepareToProcess == null) {
                        altPrePrepareToProcess = out;
                    }
                }
                try { stub.prePrepare(out); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send PrePrepare to " + peerId + ": " + ex.getMessage()); }
            }
            
            // Process the alternate PrePrepare locally so the leader can participate in voting
            if (altPrePrepareToProcess != null) {
                handlePrePrepare(altPrePrepareToProcess);
            }

        } finally {
            stateLock.unlock();
        }
    }

    private void forwardRequestToLeader(ClientRequest request) {
        int leaderId = getLeaderId();
        long v = viewChangeInProgress ? targetView : currentView;
        timerManager.ensureViewTimer(v);
        NodeServiceGrpc.NodeServiceBlockingStub leaderStub = peerStubs.get(leaderId);
        if (leaderStub != null) {
            if (attackEnabled && attackOmission) { System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not forwarding client request to leader " + leaderId); return; }
            if (!shouldDropOutboundTo(leaderId)) {
                maybeDelay();
                try { leaderStub.forwardClientRequest(request); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to forward client request to leader " + leaderId + ": " + ex.getMessage()); }
            }
        } else {
            // This can happen if the leader is the current node after a view change, handle gracefully
            if (leaderId == this.nodeId) {
                System.out.println("Node " + nodeId + ": Received forwarded request, but I am the leader now. Processing.");
                handleSubmitTransfer(request); // Process it directly
            } else {
                System.err.println("Node " + nodeId + " could not find a stub for leader " + leaderId);
            }
        }
    }

    //Handlers for Node-to-Node Protocol Messages

    public void handlePrePrepare(PrePrepareMessage msg) {
        System.out.println("Node " + nodeId + " received PrePrepare for seq=" + msg.getSequenceNumber() + " seq");

        // Primary Verification
        int expectedLeader = getLeaderId();
        int senderId = msg.getReplicaId();
        if (msg.getReplicaId() != expectedLeader) {
            System.err.println("Node " + nodeId + ": Discarding PrePrepare. Not from expected leader. Expected= " + expectedLeader + " Got= " + msg.getReplicaId());
            return;
        }

        //Signature Verification
        PublicKey senderKey = nodePublicKeys.get(senderId);
        if (senderKey == null) {
            System.err.println("Node " + nodeId + ": Discarding PrePrepare. No public key for leader " + senderId); return;
        }
        byte[] data = sigPrePrepare(msg.getView(), msg.getSequenceNumber(), senderId, msg.getRequestDigest());
        byte[] signature = msg.getSignature().toByteArray();
        if (!SignatureUtil.verify(senderKey, data, signature)) {
            System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
            System.err.println("Node " + nodeId + ": Discarding PrePrepare from leader " + senderId + ". INVALID SIGNATURE.");
            // Trigger view change due to Byzantine fault
            initiateViewChange(currentView + 1, "BYZANTINE_FAULT_INVALID_SIGNATURE");
            return;
        }
        System.out.println("Node " + nodeId + ": PrePrepare signature from leader " + senderId + " VERIFIED.");

        stateLock.lock();
        try {
            if (msg.getView() != currentView) {
                System.err.println("Node " + nodeId + ": Discarding PrePrepare. View mismatch. Local=" + currentView + " msg=" + msg.getView()); return;
            }
            // If VC is in progress, cancel it only if this PrePrepare helps the next-to-execute
            long seqForCancelCheck = msg.getSequenceNumber();
            if (viewChangeInProgress && msg.getView() == currentView && seqForCancelCheck <= lastExecutedSeq + 1) {
                System.out.println("Node " + nodeId + ": Cancelling view-change due to PrePrepare progress at seq=" + seqForCancelCheck);
                viewChangeInProgress = false;
                targetView = 0;
                viewChangeMessages.clear();
                timerManager.bumpViewActivity(currentView);
            }
            // Ignore PrePrepare only if the exact client request was already EXECUTED locally
            if (msg.getRequest() != null && msg.getRequest() != ClientRequest.getDefaultInstance()) {
                String dupKey = msg.getRequest().getClientId() + ":" + msg.getRequest().getTimestamp();
                Long prevSeq = processedClientRequests.get(dupKey);
                if (prevSeq != null) {
                    RequestState prev = getBestForSeqUnsafe(prevSeq);
                    if (prev != null && prev.getStatus() == RequestStatus.EXECUTED) {
                        if (prev.getRequest() == null || prev.getRequest() == ClientRequest.getDefaultInstance()) {
                            byte[] recomputed = computeDigest(msg.getRequest());
                            if (ByteString.copyFrom(recomputed).equals(msg.getRequestDigest())) {
                                prev.fillRequestIfMissing(msg.getRequest());
                                prev.setRequestDigestIfMissing(msg.getRequestDigest());
                                System.out.println("Node " + nodeId + ": Backfilled executed entry at seq=" + prevSeq + " from late PrePrepare for " + dupKey);
                            }
                        }
                    }
                }
            }
            long seq = msg.getSequenceNumber();
            boolean alreadyGloballyExecuted = (seq <= lastExecutedSeq);
            // Only treat PrePrepare for the next-to-execute (or earlier) as progress for VC timers
            if (seq <= lastExecutedSeq + 1) {
                timerManager.bumpViewActivity(currentView);
            }
            // Track per-view sequence range for logging completeness
            Long minKnown = viewMinSeq.get(msg.getView());
            if (minKnown == null) {
                // Default first-known min for a view to 1 per project requirement
                viewMinSeq.put(msg.getView(), 1L);
            } else if (seq < minKnown) {
                viewMinSeq.put(msg.getView(), seq);
            }
            Long maxKnown = viewMaxSeq.get(msg.getView());
            if (maxKnown == null || seq > maxKnown) {
                viewMaxSeq.put(msg.getView(), seq);
            }
            // If we already have an entry for this (view, seq), allow backfilling the missing request
            if (hasState(msg.getView(), seq)) {
                RequestState existing = getState(msg.getView(), seq);
                if (existing != null && (existing.getRequest() == null || existing.getRequest() == ClientRequest.getDefaultInstance())) {
                    byte[] recomputed = computeDigest(msg.getRequest());
                    if (ByteString.copyFrom(recomputed).equals(msg.getRequestDigest())) {
                        existing.fillRequestIfMissing(msg.getRequest());
                        existing.setRequestDigestIfMissing(msg.getRequestDigest());
                        String rkey2 = msg.getRequest().getClientId() + ":" + msg.getRequest().getTimestamp();
                        trackClientRequestUnsafe(rkey2, seq);
                        System.out.println("Node " + nodeId + ": Backfilled request for seq=" + seq + " from late PrePrepare");
                        // If we had already committed based on proofs, attempt in-order execution
                        if (existing.getStatus().ordinal() >= RequestStatus.COMMITTED.ordinal() && existing.getStatus() != RequestStatus.EXECUTED) {
                            tryExecuteInOrderUnsafe();
                        }
                    }
                }
            }
            lastSequenceNumber = Math.max(lastSequenceNumber, seq);

            ClientRequest rchk = msg.getRequest();
            if (rchk != null && rchk != ClientRequest.getDefaultInstance()) {
                byte[] recomputedDigest = computeDigest(rchk);
                if (!ByteString.copyFrom(recomputedDigest).equals(msg.getRequestDigest())) {
                    System.err.println("Node " + nodeId + ": Discarding PrePrepare. Digest mismatch for seq=" + seq); return;
                }
            }

            // Log the request state if not already present
            RequestState rs = requestLog.computeIfAbsent(key(msg.getView(), seq), k -> new RequestState(msg.getRequest(), RequestStatus.PRE_PREPARED));
            rs.setRequestDigestIfMissing(msg.getRequestDigest());
            maybeBackfillFromDigest(rs);

            // For leader checks in the future - prepare and commit phases
            rs.setPrePrepareInfo(msg.getReplicaId(), msg.getView());

            // If an old uncommitted value exists at this sequence and conflicts with the new PrePrepare
            // (e.g., after a view change), adopt the new leader's chosen value to avoid digest splits.
            if (rs.getRequest() != ClientRequest.getDefaultInstance()) {
                ByteString localDigest = ByteString.copyFrom(computeDigest(rs.getRequest()));
                if (!localDigest.equals(msg.getRequestDigest()) && rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                    System.out.println("Node " + nodeId + ": Adopting digest from PrePrepare for seq=" + seq +
                            " (overriding previous uncommitted value)");
                    rs.replaceRequestAndDigest(msg.getRequest(), msg.getRequestDigest());
                    rs.clearVotes();
                }
            }

            // Update status only if it's strictly progressing
            if (rs.getStatus().ordinal() < RequestStatus.PRE_PREPARED.ordinal()) {
                rs.setStatus(RequestStatus.PRE_PREPARED);
                System.out.println("Node " + nodeId + ": Status set to PRE-PREPARED for seq=" + seq);
            } else {
                System.out.println("Node " + nodeId + ": PrePrepare for seq=" + seq + " received, but status is already " + rs.getStatus() + ". Ignoring status update.");
            }

            // No longer "waiting" for this request as a raw client request
            if (msg.getRequest() != null && msg.getRequest() != ClientRequest.getDefaultInstance()) {
                String rkey = msg.getRequest().getClientId() + ":" + msg.getRequest().getTimestamp();
                pendingClientRequests.remove(rkey);
                pendingClientRequestBodies.remove(rkey);
                trackClientRequestUnsafe(rkey, seq);
            }

            //Send Prepare Message
            if (attackEnabled && attackCrash) {
                System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] CRASH: Received and logged PrePrepare for seq=" + seq + " but NOT sending Prepare message");
                return;
            }

            PrepareMessage prepare = PrepareMessage.newBuilder()
                    .setView(currentView)
                    .setSequenceNumber(seq)
                    .setRequestDigest(msg.getRequestDigest())
                    .setReplicaId(this.nodeId)
                    .setSignature(ByteString.copyFrom(signBytes(sigPrepare(currentView, seq, this.nodeId, msg.getRequestDigest()))))
                    .build();

            if (attackEnabled && attackOmission) { System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not sending Prepare to leader " + senderId + " for seq=" + seq); return; }
            NodeServiceGrpc.NodeServiceBlockingStub leaderStub = peerStubs.get(senderId); // Send back to leader
            if (leaderStub != null) {
                if (!shouldDropOutboundTo(senderId)) {
                    maybeDelay();
                    try { leaderStub.sendPrepare(prepare); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send Prepare to leader " + senderId + ": " + ex.getMessage()); }
                }
            } else if (senderId == this.nodeId) {
                // If this node *is* the leader, handle the prepare locally
                handleSendPrepare(prepare);
            } else {
                System.err.println("Node " + nodeId + ": No stub found for leader " + senderId + " to send Prepare.");
            }

            if (alreadyGloballyExecuted && rs.getStatus().ordinal() < RequestStatus.EXECUTED.ordinal()) {
                rs.setStatus(RequestStatus.EXECUTED);
            }
        } finally {
            stateLock.unlock();
        }
    }

    public void handleSendPrepare(PrepareMessage msg) {
        // VC cancellation is gated by next-to-execute progress inside the locked section below
        if (!isLeader()) {
            System.err.println("Node " + nodeId + ": Received SendPrepare, but I am not the leader. Ignoring.");
            return; // Only for the leader/collector.
        }
        System.out.println("Leader " + nodeId + " received a Prepare message from node " + msg.getReplicaId());


        int replicaId = msg.getReplicaId();
        PublicKey replicaKey = nodePublicKeys.get(replicaId);
        if (replicaKey == null) {
            System.err.println("Leader " + nodeId + ": Discarding Prepare. No public key for node " + replicaId); return;
        }
        byte[] data = sigPrepare(msg.getView(), msg.getSequenceNumber(), replicaId, msg.getRequestDigest());
        byte[] signature = msg.getSignature().toByteArray();
        if (!SignatureUtil.verify(replicaKey, data, signature)) {
            System.err.println("Leader " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
            System.err.println("Leader " + nodeId + ": Discarding Prepare from node " + replicaId + ". INVALID SIGNATURE."); return;
        }
        System.out.println("Leader " + nodeId + ": Prepare signature from node " + replicaId + " VERIFIED.");

        //Collect Votes and Broadcast
        stateLock.lock();
        try {
            long seq = msg.getSequenceNumber();
            // If VC is in progress, cancel it only if this Prepare helps the next-to-execute
            if (viewChangeInProgress && msg.getView() == currentView && seq <= lastExecutedSeq + 1) {
                System.out.println("Node " + nodeId + ": Cancelling view-change due to Prepare progress at seq=" + seq);
                viewChangeInProgress = false;
                targetView = 0;
                viewChangeMessages.clear();
                timerManager.bumpViewActivity(currentView);
            }

            // Validate view number matches current view
            if (msg.getView() != currentView) {
                System.err.println("Leader " + nodeId + ": Discarding Prepare from " + replicaId +
                        ". View mismatch. LocalView=" + currentView + ", MsgView=" + msg.getView());
                return;
            }

            RequestState rs = requestLog.computeIfAbsent(key(msg.getView(), seq), s -> {
                System.out.println("Leader " + nodeId + ": Received Prepare for seq=" + seq + " before PrePrepare. Creating placeholder log entry.");
                RequestState newRs = new RequestState(ClientRequest.getDefaultInstance(), RequestStatus.PRE_PREPARED);
                // For equivocation attack: set leader info if this is the leader creating the entry
                newRs.setPrePrepareInfo(this.nodeId, msg.getView());
                newRs.setRequestDigestIfMissing(msg.getRequestDigest());
                return newRs;
            });

            // Validate that we're in the right phase to accept prepares
            if (rs.getStatus().ordinal() < RequestStatus.PRE_PREPARED.ordinal()) {
                System.err.println("Leader " + nodeId + ": Received Prepare for seq=" + seq +
                        " but status is only " + rs.getStatus() + ". Should be at least PRE_PREPARED.");
                return;
            }

            if (rs.getStatus().ordinal() >= RequestStatus.COMMITTED.ordinal()) {
                if (rs.getCommitCertificateView() != null && rs.getCommitCertificateView() == currentView) {
                    System.out.println("Leader " + nodeId + ": Received Prepare for seq=" + seq +
                            " but already have commit certificate in view " + currentView + ". Ignoring.");
                    return;
                }
                System.out.println("Leader " + nodeId + ": Received Prepare for seq=" + seq +
                        " but already at " + rs.getStatus() + ". Reconfirming quorum for new view " + currentView + ".");
            }

            // Verify PrePrepare was from legitimate leader
            if (rs.getPrePrepareLeaderId() != null) {
                // Calculate who would have been the leader for the PrePrepare's view
                int expectedPrePrepareLeader = (int) ((msg.getView() - 1) % n) + 1;

                if (rs.getPrePrepareLeaderId() != expectedPrePrepareLeader) {
                    // During equivocation attack, the leader may create entries without sending PrePrepare to itself
                    // Check if this is the leader and it's an equivocation scenario
                    if (!(this.nodeId == expectedPrePrepareLeader && rs.getPrePrepareLeaderId() == this.nodeId)) {
                        System.err.println("Leader " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                        System.err.println("Leader " + nodeId + ": Discarding Prepare for seq=" + seq +
                                ". PrePrepare was from node " + rs.getPrePrepareLeaderId() +
                                " but should be from leader " + expectedPrePrepareLeader);
                        return;
                    }
                }

                System.out.println("Leader " + nodeId + ": Verified PrePrepare for seq=" + seq +
                        " was from legitimate leader");
            }

            // Validate digest consistency
            ByteString rsDigest = rs.getRequestDigest();
            if (rsDigest != null && !rsDigest.equals(msg.getRequestDigest())) {
                // Digest mismatch - check if we can adopt the incoming digest
                if (rs.getRequest() != ClientRequest.getDefaultInstance()) {
                    // We have a request body - verify it matches our digest
                    ByteString computedDigest = ByteString.copyFrom(computeDigest(rs.getRequest()));
                    if (!computedDigest.equals(msg.getRequestDigest())) {
                        if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal() &&
                                rs.getPrePrepareView() != null && rs.getPrePrepareView() == currentView &&
                                rs.getPrePrepareLeaderId() != null && rs.getPrePrepareLeaderId() == this.nodeId) {
                            System.out.println("Leader " + nodeId + ": Adopting digest from Prepare for seq=" + seq +
                                    " (overriding previous unprepared value)");
                            rs.replaceRequestAndDigest(ClientRequest.getDefaultInstance(), msg.getRequestDigest());
                            rs.clearVotes();
                        } else {
                            System.err.println("Leader " + nodeId + ": Discarding Prepare from " + replicaId + ". Digest mismatch for seq=" + seq);
                            return;
                        }
                    }
                } else {
                    // No request body, just digest mismatch
                    System.err.println("Leader " + nodeId + ": Discarding Prepare from " + replicaId + ". Digest mismatch for seq=" + seq + 
                            " (expected=" + bytesToHex(rsDigest.toByteArray()).substring(0, 12) + 
                            ", got=" + bytesToHex(msg.getRequestDigest().toByteArray()).substring(0, 12) + ")");
                    return;
                }
            } else if (rsDigest == null) {
                // No digest stored yet, adopt the one from the Prepare message
                rs.setRequestDigestIfMissing(msg.getRequestDigest());
            }

            // Add the vote
            boolean quorumReached = rs.addPrepareVote(msg, f);
            int threshold = 2 * f + 1; // n-f quorum

            boolean alreadyPreparedThisView = rs.getPreparedCertificateView() != null && rs.getPreparedCertificateView() == currentView;

            if (quorumReached) {
                if (alreadyPreparedThisView) {
                    System.out.println("Leader " + nodeId + ": Already broadcast CollectedPreparations for seq=" + seq + " in view " + currentView + "; ignoring additional prepares.");
                } else {
                    if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal()) {
                        rs.setStatus(RequestStatus.PREPARED);
                        System.out.println("Leader " + nodeId + ": Status set to PREPARED for seq=" + seq);
                    } else {
                        System.out.println("Leader " + nodeId + ": Re-confirmed PREPARE quorum for seq=" + seq + " in view=" + currentView + " (status=" + rs.getStatus() + ")");
                    }

                    // CHECK: If crash attack (as leader), don't broadcast CollectedPreparations
                    if (attackEnabled && attackCrash) {
                        System.out.println("Leader " + nodeId + " [BYZANTINE BEHAVIOUR] CRASH: Got 2f+1 prepares for seq=" + seq + " but NOT broadcasting CollectedPreparations");
                        return;
                    }

                    List<PrepareMessage> collected = new ArrayList<>(rs.getPrepareMessages());
                    CollectedPreparations.Builder cpBuilder = CollectedPreparations.newBuilder()
                            .setView(currentView)
                            .setSequenceNumber(seq)
                            .setRequestDigest(msg.getRequestDigest())
                            .addAllPrepareMessages(collected);
                    ClientRequest maybeReq = rs.getRequest();
                    if (maybeReq != null && maybeReq != ClientRequest.getDefaultInstance()) {
                        byte[] recomputed = computeDigest(maybeReq);
                        if (ByteString.copyFrom(recomputed).equals(msg.getRequestDigest())) {
                            cpBuilder.setRequest(maybeReq);
                        }
                    }
                    CollectedPreparations cp = cpBuilder
                            .setCollectorSignature(ByteString.copyFrom(signBytes(sigCollectedPreparations(currentView, seq, msg.getRequestDigest()))))
                            .build();

                    rs.markPreparedInView(currentView);

                    System.out.println("Leader " + nodeId + " broadcasting CollectedPreparations for seq=" + seq + " with " + collected.size() + " prepares (threshold=" + threshold + ")");
                    for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
                        int peerId = e.getKey();
                        if (peerId == this.nodeId) continue;
                        if (attackEnabled && attackOmission) { System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not broadcasting CollectedPreparations to peer " + peerId + " for seq=" + seq); continue; }
                        if (shouldDropOutboundTo(peerId)) continue;
                        maybeDelay();
                        try { e.getValue().broadcastPrepare(cp); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send CollectedPreparations to " + peerId + ": " + ex.getMessage()); }
                    }
                    // Also process it locally
                    handleBroadcastPrepare(cp);

                    // Contribute leader's own Commit vote to help reach 2f+1 under equivocation
                    CommitMessage selfCommit = CommitMessage.newBuilder()
                            .setView(currentView)
                            .setSequenceNumber(seq)
                            .setRequestDigest(msg.getRequestDigest())
                            .setReplicaId(this.nodeId)
                            .setSignature(ByteString.copyFrom(signBytes(sigCommit(currentView, seq, this.nodeId, msg.getRequestDigest()))))
                            .build();
                    handleSendCommit(selfCommit);
                }
            }
        } finally {
            stateLock.unlock();
        }
    }

    public void handleBroadcastPrepare(CollectedPreparations msg) {
        System.out.println("Node " + nodeId + " received collected preparations for seq=" + msg.getSequenceNumber());
        // VC cancellation is gated by next-to-execute progress inside the locked section below

        int collectorId = (int) ((msg.getView() - 1) % n) + 1;
        PublicKey collectorKey = nodePublicKeys.get(collectorId);
        if (collectorKey == null) {
            System.err.println("Node " + nodeId + ": Discarding CollectedPreparations. No public key for collector " + collectorId); return;
        }
        byte[] data = sigCollectedPreparations(msg.getView(), msg.getSequenceNumber(), msg.getRequestDigest());
        byte[] signature = msg.getCollectorSignature().toByteArray();
        if (!SignatureUtil.verify(collectorKey, data, signature)) {
            System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
            System.err.println("Node " + nodeId + ": Discarding CollectedPreparations from collector " + collectorId + ". INVALID SIGNATURE.");
            // Trigger view change due to Byzantine fault
            initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COLLECTOR_SIGNATURE");
            return;
        }
        System.out.println("Node " + nodeId + ": CollectedPreparations signature from collector " + collectorId + " VERIFIED.");

        // Verify signatures within PrepareMessages
        List<PrepareMessage> preparesList = msg.getPrepareMessagesList();

        System.out.println("Node " + nodeId + ": Verifying " + preparesList.size() +
                " individual prepare signatures...");

        Set<Integer> verifiedReplicas = new HashSet<>();

        for (PrepareMessage prepareMsg : preparesList) {
            int replicaId = prepareMsg.getReplicaId();

            // No duplicate replicas in the list
            if (verifiedReplicas.contains(replicaId)) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Collector included duplicate prepare from replica " + replicaId);
                return;
            }

            //View consistency
            if (prepareMsg.getView() != msg.getView()) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Prepare from replica " + replicaId +
                        " has view " + prepareMsg.getView() +
                        " but CollectedPreparations has view " + msg.getView());
                return;
            }

            //Sequence consistency
            if (prepareMsg.getSequenceNumber() != msg.getSequenceNumber()) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Prepare from replica " + replicaId +
                        " has seq " + prepareMsg.getSequenceNumber() +
                        " but CollectedPreparations has seq " + msg.getSequenceNumber());
                return;
            }

            // Digest consistency
            if (!prepareMsg.getRequestDigest().equals(msg.getRequestDigest())) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Prepare from replica " + replicaId +
                        " has different digest than CollectedPreparations");
                return;
            }

            //Verify the signature
            PublicKey replicaKey = nodePublicKeys.get(replicaId);
            if (replicaKey == null) {
                System.err.println("Node " + nodeId + ": No public key for replica " + replicaId);
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_MISSING_REPLICA_KEY");
                return;
            }

            byte[] prepareData = sigPrepare(msg.getView(), msg.getSequenceNumber(), replicaId, msg.getRequestDigest());
            byte[] prepareSignature = prepareMsg.getSignature().toByteArray();

            if (!SignatureUtil.verify(replicaKey, prepareData, prepareSignature)) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Prepare from replica " + replicaId +
                        " has INVALID SIGNATURE in CollectedPreparations");
                return;
            }

            verifiedReplicas.add(replicaId);
        }

        //Verify we have enough valid prepares (2f+1)
        int requiredPrepares = 2 * f + 1;
        if (verifiedReplicas.size() < requiredPrepares) {
            System.err.println("Node " + nodeId + ": CollectedPreparations only has " +
                    verifiedReplicas.size() + " valid prepares, need " + requiredPrepares);
            return;
        }

        System.out.println("Node " + nodeId + ": All " + verifiedReplicas.size() +
                " prepare signatures VERIFIED in CollectedPreparations");

        // Update State and Send Commit
        stateLock.lock();
        try {
            if (msg.getView() > currentView) {
                System.err.println("Node " + nodeId + ": Discarding CollectedPreparations. Future view. Local=" + currentView + " msg=" + msg.getView());
                return;
            }
            boolean sameView = (msg.getView() == currentView);
            long seq = msg.getSequenceNumber();
            boolean alreadyExecuted = (seq <= lastExecutedSeq);
            if (alreadyExecuted) {
                System.out.println("Node " + nodeId + ": Received CollectedPreparations for already executed seq=" + seq + " — storing proofs only");
            }
            // If VC is in progress, cancel it only if this CollectedPreparations helps the next-to-execute
            if (!alreadyExecuted && sameView && viewChangeInProgress && seq <= lastExecutedSeq + 1) {
                System.out.println("Node " + nodeId + ": Cancelling view-change due to CollectedPreparations progress at seq=" + seq);
                viewChangeInProgress = false;
                targetView = 0;
                viewChangeMessages.clear();
                timerManager.bumpViewActivity(currentView);
            }
            // Only treat prepares for next-to-execute (or earlier) as progress for VC timers
            if (sameView && seq <= lastExecutedSeq + 1) {
                timerManager.bumpViewActivity(currentView);
            }
            RequestState rs = requestLog.computeIfAbsent(key(msg.getView(), seq), s -> {
                // We don't have the original request yet, but we trust the verified collector
                return new RequestState(ClientRequest.getDefaultInstance(), RequestStatus.PREPARED);
            });
            // Sync request/digest from collector
            rs.setRequestDigestIfMissing(msg.getRequestDigest());
            if (msg.hasRequest() && msg.getRequest() != ClientRequest.getDefaultInstance()) {
                byte[] recomputed = computeDigest(msg.getRequest());
                if (ByteString.copyFrom(recomputed).equals(msg.getRequestDigest())) {
                    rs.fillRequestIfMissing(msg.getRequest());
                    String rk = msg.getRequest().getClientId() + ":" + msg.getRequest().getTimestamp();
                    trackClientRequestUnsafe(rk, seq);
                }
            }
            // Try to backfill request body using digest if we have it elsewhere
            maybeBackfillFromDigest(rs);

            // If local logged value conflicts
            if (rs.getRequest() != ClientRequest.getDefaultInstance() &&
                    !msg.getRequestDigest().equals(ByteString.copyFrom(computeDigest(rs.getRequest())))) {
                if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                    System.out.println("Node " + nodeId + ": Adopting digest from CollectedPreparations for seq=" + seq +
                            " (overriding previous uncommitted value)");
                    ClientRequest adopt = msg.hasRequest() ? msg.getRequest() : ClientRequest.getDefaultInstance();
                    rs.replaceRequestAndDigest(adopt, msg.getRequestDigest());
                    rs.clearVotes();
                } else {
                    System.err.println("Node " + nodeId + ": Discarding CollectedPreparations. Digest mismatch with logged request for seq=" + seq);
                    return;
                }
            }

            // Update status only if progressing
            if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal()) {
                rs.setStatus(RequestStatus.PREPARED);
                System.out.println("Node " + nodeId + ": Status set to PREPARED for seq=" + seq);
            }

            rs.markPreparedInView(msg.getView());

            for (PrepareMessage pm : msg.getPrepareMessagesList()) {
                try {
                    rs.addPrepareVote(pm, f);
                } catch (Exception ignored) {}
            }

            // Send Commit back to collector (leader)
            CommitMessage commit = CommitMessage.newBuilder()
                    .setView(currentView)
                    .setSequenceNumber(seq)
                    .setRequestDigest(msg.getRequestDigest())
                    .setReplicaId(this.nodeId)
                    .setSignature(ByteString.copyFrom(signBytes(sigCommit(currentView, seq, this.nodeId, msg.getRequestDigest()))))
                    .build();

            NodeServiceGrpc.NodeServiceBlockingStub leaderStub = peerStubs.get(collectorId);
            if (leaderStub != null) {
                if (attackEnabled && attackOmission) { System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not sending Commit to collector " + collectorId + " for seq=" + seq); return; }
                if (!shouldDropOutboundTo(collectorId)) {
                    maybeDelay();
                    try { leaderStub.sendCommit(commit); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send Commit to collector " + collectorId + ": " + ex.getMessage()); }
                }
            } else if (collectorId == this.nodeId) {
                // If this node is the leader, handle locally
                handleSendCommit(commit);
            } else {
                System.err.println("Node " + nodeId + ": No stub found for leader " + collectorId + " to send Commit.");
            }
        } finally {
            stateLock.unlock();
        }
    }

    public void handleSendCommit(CommitMessage msg) {
        // VC cancellation is gated by next-to-execute progress inside the locked section below
        if (!isLeader()) {
            System.err.println("Node " + nodeId + ": Received SendCommit, but I am not the leader. Ignoring.");
            return;
        }
        System.out.println("Leader " + nodeId + " received a Commit message from node " + msg.getReplicaId());

        // Verify backup's signature
        int replicaId = msg.getReplicaId();
        PublicKey replicaKey = nodePublicKeys.get(replicaId);
        if (replicaKey == null) {
            System.err.println("Leader " + nodeId + ": Discarding Commit. No public key for node " + replicaId); return;
        }
        byte[] data = sigCommit(msg.getView(), msg.getSequenceNumber(), replicaId, msg.getRequestDigest());
        byte[] signature = msg.getSignature().toByteArray();
        if (!SignatureUtil.verify(replicaKey, data, signature)) {
            System.err.println("Leader " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
            System.err.println("Leader " + nodeId + ": Discarding Commit from node " + replicaId + ". INVALID SIGNATURE."); return;
        }
        System.out.println("Leader " + nodeId + ": Commit signature from node " + replicaId + " VERIFIED.");

        // Validate view number matches current view
        if (msg.getView() != currentView) {
            System.err.println("Leader " + nodeId + ": Discarding Commit from " + replicaId +
                    ". View mismatch. LocalView=" + currentView + ", MsgView=" + msg.getView());
            return;
        }

        // Collect Votes and Broadcast
        stateLock.lock();
        try {
            long seq = msg.getSequenceNumber();
            // Only treat commits for next-to-execute (or earlier) as progress for VC timers
            if (seq <= lastExecutedSeq + 1) {
                timerManager.bumpViewActivity(currentView);
            }
            RequestState rs = requestLog.computeIfAbsent(key(msg.getView(), seq), s -> {
                System.out.println("Leader " + nodeId + ": Received Commit for seq=" + seq + " before PrePrepare/Prepare. Creating placeholder log entry.");
                return new RequestState(ClientRequest.getDefaultInstance(), RequestStatus.PRE_PREPARED);
            });

            boolean alreadyCommittedThisView = rs.getCommitCertificateView() != null && rs.getCommitCertificateView() == currentView;
            if (seq <= lastExecutedSeq && alreadyCommittedThisView) {
                System.out.println("Leader " + nodeId + ": Ignoring Commit for already executed seq=" + seq + " (already have commit certificate in view " + currentView + ")");
                return;
            }

            // Validate that we're in the right phase to accept commits
            if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal()) {
                System.err.println("Leader " + nodeId + ": Received Commit for seq=" + seq +
                        " but status is only " + rs.getStatus() + ". Should be at least PREPARED.");
                return;
            }

            if (rs.getStatus().ordinal() >= RequestStatus.EXECUTED.ordinal()) {
                if (rs.getCommitCertificateView() != null && rs.getCommitCertificateView() == currentView) {
                    System.out.println("Leader " + nodeId + ": Received Commit for seq=" + seq +
                            " but already broadcast certificate for current view " + currentView + ". Ignoring.");
                    return;
                }
                System.out.println("Leader " + nodeId + ": Received Commit for seq=" + seq +
                        " after execution; collecting new-view certificate.");
            }

            // Validate digest
            if (rs.getRequest() != ClientRequest.getDefaultInstance() && !msg.getRequestDigest().equals(ByteString.copyFrom(computeDigest(rs.getRequest())))) {
                System.err.println("Leader " + nodeId + ": Discarding Commit from " + replicaId + ". Digest mismatch for seq=" + seq);
                return;
            }

            // Add vote
            boolean quorumReached = rs.addCommitVote(msg, f);
            int threshold = 2 * f + 1; // Need n-f = 2f+1 commits
            alreadyCommittedThisView = rs.getCommitCertificateView() != null && rs.getCommitCertificateView() == currentView;

            if (!quorumReached) {
                return;
            }

            if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal()) {
                System.err.println("Leader " + nodeId + ": Reached commit quorum for seq=" + seq + " but was not PREPARED yet. Status: " + rs.getStatus() + ". Holding commit broadcast.");
                return;
            }

            if (alreadyCommittedThisView) {
                System.out.println("Leader " + nodeId + ": Already broadcast CollectedCommits for seq=" + seq + " in view " + currentView + "; ignoring additional commits.");
                return;
            }

            if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                rs.setStatus(RequestStatus.COMMITTED);
                System.out.println("Leader " + nodeId + ": Status set to COMMITTED for seq=" + seq);
            } else {
                System.out.println("Leader " + nodeId + ": Re-confirmed COMMIT quorum for seq=" + seq + " in view=" + currentView + " (status=" + rs.getStatus() + ")");
            }

            //If crash attack (as leader), don't broadcast CollectedCommits
            if (attackEnabled && attackCrash) {
                System.out.println("Leader " + nodeId + " [BYZANTINE BEHAVIOUR] CRASH: Got 2f+1 commits for seq=" + seq + " but NOT broadcasting CollectedCommits");
                return;
            }

            List<CommitMessage> commits = new ArrayList<>(rs.getCommitMessages());
            CollectedCommits tmp = CollectedCommits.newBuilder()
                    .setView(currentView)
                    .setSequenceNumber(seq)
                    .setRequestDigest(msg.getRequestDigest())
                    .addAllCommitMessages(commits)
                    .build();
            byte[] ccCanonical = canonicalizeCollectedCommits(tmp);
            CollectedCommits cc = CollectedCommits.newBuilder(tmp)
                    .setCollectorSignature(ByteString.copyFrom(signBytes(ccCanonical)))
                    .build();

            rs.markCommittedInView(currentView);

            System.out.println("Leader " + nodeId + " broadcasting CollectedCommits for seq=" + seq + " with " + commits.size() + " commits (threshold=" + threshold + ")");
            // Broadcast to all *other* nodes (apply delay/drop) unless omission attack
            if (attackEnabled && attackOmission) {
                System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not broadcasting CollectedCommits for seq=" + seq);
            } else {
                for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
                    int peerId = e.getKey();
                    if (peerId == this.nodeId) continue;
                    if (shouldDropOutboundTo(peerId)) continue;
                    maybeDelay();
                    try { e.getValue().broadcastCommit(cc); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send CollectedCommits to " + peerId + ": " + ex.getMessage()); }
                }
            }
            // process it locally
            handleBroadcastCommit(cc);
        } finally {
            stateLock.unlock();
        }
    }

    public void handleBroadcastCommit(CollectedCommits msg) {
        System.out.println("Node " + nodeId + " received collected commits for seq=" + msg.getSequenceNumber());
        // VC cancellation is gated by next-to-execute progress inside the locked section below

        // Verify collector's signature
        int collectorId = (int) ((msg.getView() - 1) % n) + 1; // leader for msg.getView()
        PublicKey collectorKey = nodePublicKeys.get(collectorId);
        if (collectorKey == null) {
            System.err.println("Node " + nodeId + ": Discarding CollectedCommits. No public key for collector " + collectorId); return;
        }
        byte[] data = canonicalizeCollectedCommits(msg);
        byte[] signature = msg.getCollectorSignature().toByteArray();
        if (!SignatureUtil.verify(collectorKey, data, signature)) {
            System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
            System.err.println("Node " + nodeId + ": Discarding CollectedCommits from collector " + collectorId + ". INVALID SIGNATURE.");
            initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COMMIT_COLLECTOR_SIGNATURE");
            return;
        }
        System.out.println("Node " + nodeId + ": CollectedCommits signature from collector " + collectorId + " VERIFIED.");


        // Verify signatures within CommitMessages
        List<CommitMessage> commitsList = msg.getCommitMessagesList();

        System.out.println("Node " + nodeId + ": Verifying " + commitsList.size() +
                " individual commit signatures...");

        Set<Integer> verifiedReplicas = new HashSet<>();

        for (CommitMessage commitMsg : commitsList) {
            int replicaId = commitMsg.getReplicaId();

            // No duplicate replicas
            if (verifiedReplicas.contains(replicaId)) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Collector included duplicate commit from replica " + replicaId);
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_DUPLICATE_COMMIT");
                return;
            }

            // View consistency
            if (commitMsg.getView() != msg.getView()) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Commit from replica " + replicaId +
                        " has view " + commitMsg.getView() +
                        " but CollectedCommits has view " + msg.getView());
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COMMIT_VIEW_MISMATCH");
                return;
            }

            // Sequence consistency
            if (commitMsg.getSequenceNumber() != msg.getSequenceNumber()) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Commit from replica " + replicaId +
                        " has seq " + commitMsg.getSequenceNumber() +
                        " but CollectedCommits has seq " + msg.getSequenceNumber());
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COMMIT_SEQ_MISMATCH");
                return;
            }

            // Digest consistency
            if (!commitMsg.getRequestDigest().equals(msg.getRequestDigest())) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Commit from replica " + replicaId +
                        " has different digest than CollectedCommits");
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COMMIT_DIGEST_MISMATCH");
                return;
            }

            // Verify signature
            PublicKey replicaKey = nodePublicKeys.get(replicaId);
            if (replicaKey == null) {
                System.err.println("Node " + nodeId + ": No public key for replica " + replicaId);
                return;
            }

            byte[] commitData = sigCommit(msg.getView(), msg.getSequenceNumber(), replicaId, commitMsg.getRequestDigest());
            byte[] commitSignature = commitMsg.getSignature().toByteArray();

            if (!SignatureUtil.verify(replicaKey, commitData, commitSignature)) {
                System.err.println("Node " + nodeId + ": *** BYZANTINE FAULT DETECTED ***");
                System.err.println("Node " + nodeId + ": Commit from replica " + replicaId +
                        " has INVALID SIGNATURE in CollectedCommits");
                initiateViewChange(currentView + 1, "BYZANTINE_FAULT_COMMIT_SIGNATURE_INVALID");
                return;
            }

            verifiedReplicas.add(replicaId);
        }

        // Verify we have enough valid commits (2f+1)
        int requiredCommits = 2 * f + 1;
        if (verifiedReplicas.size() < requiredCommits) {
            System.err.println("Node " + nodeId + ": CollectedCommits only has " +
                    verifiedReplicas.size() + " valid commits, need " + requiredCommits);
            return;
        }

        System.out.println("Node " + nodeId + ": All " + verifiedReplicas.size() +
                " commit signatures VERIFIED in CollectedCommits");

        // Update State and Execute
        stateLock.lock();
        try {
            if (msg.getView() > currentView) {
                System.err.println("Node " + nodeId + ": Discarding CollectedCommits. Future view. Local=" + currentView + " msg=" + msg.getView());
                return;
            }
            boolean sameView = (msg.getView() == currentView);
            long seq = msg.getSequenceNumber();
            // Ignore commits for sequences already executed globally
            if (seq <= lastExecutedSeq) {
                System.out.println("Node " + nodeId + ": Ignoring CollectedCommits for already executed seq=" + seq);
                return;
            }
            // If VC is in progress, cancel it only if this CollectedCommits helps the next-to-execute
            if (sameView && viewChangeInProgress && seq <= lastExecutedSeq + 1) {
                System.out.println("Node " + nodeId + ": Cancelling view-change due to CollectedCommits progress at seq=" + seq);
                viewChangeInProgress = false;
                targetView = 0;
                viewChangeMessages.clear();
                timerManager.bumpViewActivity(currentView);
            }
            // Only treat commits for next-to-execute (or earlier) as progress for VC timers
            if (sameView && seq <= lastExecutedSeq + 1) {
                timerManager.bumpViewActivity(currentView);
            }
            RequestState rs = requestLog.computeIfAbsent(key(msg.getView(), seq), s -> {
                System.out.println("Node " + nodeId + ": Received CollectedCommits for seq=" + seq + " before PrePrepare/Prepare. Creating placeholder log entry.");
                return new RequestState(ClientRequest.getDefaultInstance(), RequestStatus.PRE_PREPARED);
            });
            rs.setRequestDigestIfMissing(msg.getRequestDigest());
            // Try to backfill request body using digest if we have it elsewhere
            maybeBackfillFromDigest(rs);

            // If local logged value conflicts
            if (rs.getRequest() != ClientRequest.getDefaultInstance() &&
                    !msg.getRequestDigest().equals(ByteString.copyFrom(computeDigest(rs.getRequest())))) {
                if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                    System.out.println("Node " + nodeId + ": Adopting digest from CollectedCommits for seq=" + seq +
                            " (overriding previous uncommitted value)");
                    rs.replaceRequestAndDigest(ClientRequest.getDefaultInstance(), msg.getRequestDigest());
                    rs.clearVotes();
                } else {
                    System.err.println("Node " + nodeId + ": Discarding CollectedCommits. Digest mismatch with logged request for seq=" + seq); return;
                }
            }

            // Update status only if progressing. If commit arrives before prepares are processed,
            // elevate to PREPARED and continue to COMMITTED to avoid dropping the transaction.
            if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
                if (rs.getStatus().ordinal() < RequestStatus.PREPARED.ordinal()){
                    rs.setStatus(RequestStatus.PREPARED);
                    System.out.println("Node " + nodeId + ": Elevated status to PREPARED due to valid CollectedCommits for seq=" + seq);
                }
                rs.setStatus(RequestStatus.COMMITTED);
                System.out.println("Node " + nodeId + ": Status set to COMMITTED for seq=" + seq);

                // Strict in-order attempt to execute from lastExecutedSeq+1 forward
                tryExecuteInOrderUnsafe();
            } else if (rs.getStatus() == RequestStatus.COMMITTED && rs.getStatus() != RequestStatus.EXECUTED) {
                // Already committed earlier; attempt in-order execution now
                tryExecuteInOrderUnsafe();
            }

            rs.markCommittedInView(msg.getView());
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Called by TimerManager when no progress is observed in the current view.
     */
    public void handleViewInactivityTimeout(long view) {
        System.err.println("[NODE] Node-" + nodeId + " VIEW INACTIVITY timeout | view=" + view + " | current-view=" + currentView);
        stateLock.lock();
        try {
            if (viewChangeInProgress) {
                if (view == this.targetView) {
                    // Allow escalation only if there is real pending work
                    if (!hasPendingWorkUnsafe()) {
                        System.out.println("Node " + nodeId + ": No pending work during VC; ignoring escalation timer");
                        return;
                    }
                    System.out.println("Node " + nodeId + ": Escalating view change due to inactivity in target view " + targetView);
                    initiateViewChange(targetView + 1, "VIEW_INACTIVITY_ESCALATION");
                } else {
                    System.out.println("Node " + nodeId + ": Ignoring timer for view " + view + " while VC to " + targetView + " is in progress");
                }
                return;
            }

            if (view != this.currentView) {
                System.out.println("Node " + nodeId + ": Ignoring view timer for old view " + view + " (current view=" + currentView + ")");
                return;
            }

            // Only initiate a new view change if there is actual pending work in this view
            if (!hasPendingWorkUnsafe()) {
                System.out.println("Node " + nodeId + ": No pending work; ignoring view inactivity timeout");
                return;
            }

            System.out.println("Node " + nodeId + ": Timer expired - initiating view change (suspected faulty leader)");
            initiateViewChange(view + 1, "VIEW_INACTIVITY");
        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Initiates a view change to the specified new view.
     */
    private void initiateViewChange(long newView, String reason) {
        System.out.println("Node " + nodeId + ": Initiating view change to view " + newView +
                " (reason: " + reason + ")");

        // Mark view change in progress
        this.viewChangeInProgress = true;
        this.targetView = newView;

        // Stop all timers for current view
        timerManager.reset();

        // Start a timer for the target view unconditionally to allow escalation
        // if the next leader is also faulty (e.g., view 2 -> view 3).
        timerManager.startViewTimer(newView);

        // Collect all prepared requests (requests with 2f+1 prepare messages)
        List<CollectedPreparations> preparedProofs = new ArrayList<>();

        for (Map.Entry<ViewSeq, RequestState> entry : requestLog.entrySet()) {
            RequestState rs = entry.getValue();
            // According to PBFT, only include requests that have actually received 2f+1 prepare messages
            if (rs.getPrepareMessages().size() >= (2 * f + 1)) {
                // Create a CollectedPreparations proof for this prepared request
                // Choose digest: prefer stored requestDigest; if absent, compute from request (may be NO-OP if missing)
                ByteString proofDigest = rs.getRequestDigest();
                if (proofDigest == null) {
                    ClientRequest r = rs.getRequest();
                    if (r == null) r = ClientRequest.getDefaultInstance();
                    proofDigest = ByteString.copyFrom(computeDigest(r));
                }

                Long pvcView = rs.getPreparedCertificateView();
                Long ppView = rs.getPrePrepareView();
                Long proofViewBoxed = pvcView;
                if (proofViewBoxed == null) {
                    for (PrepareMessage pmv : rs.getPrepareMessages()) { proofViewBoxed = pmv.getView(); break; }
                }
                long proofView = (proofViewBoxed != null) ? proofViewBoxed : (ppView != null ? ppView : currentView);
                CollectedPreparations.Builder proofBuilder = CollectedPreparations.newBuilder()
                        .setView(proofView)
                        .setSequenceNumber(entry.getKey().seq)
                        .setRequestDigest(proofDigest)
                        .addAllPrepareMessages(rs.getPrepareMessages());

                // Include the actual request if we have it
                if (rs.getRequest() != null && rs.getRequest() != ClientRequest.getDefaultInstance()) {
                    proofBuilder.setRequest(rs.getRequest());
                    System.out.println("Node " + nodeId + ": Including request in view-change for seq=" + entry.getKey().seq);
                }

                preparedProofs.add(proofBuilder.build());
            }
        }

        // Create and sign view-change message
        ViewChangeMessage.Builder vb = ViewChangeMessage.newBuilder()
                .setNewView(newView)
                .setReplicaId(this.nodeId)
                .addAllPreparedProofs(preparedProofs);
        if (checkpointEnabled && lastStableCheckpointDigest != null && lastStableCheckpointSeq > 0) {
            CheckpointCertificate cert = buildStableCheckpointCertificate();
            if (cert != null) {
                vb.setStableCheckpoint(cert);
                String hex = bytesToHex(cert.getStateDigest().toByteArray());
                System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Attaching stable checkpoint to VC newView=" + newView + " seq=" + cert.getSequenceNumber() + " proofs=" + cert.getProofsCount() + " digest=" + (hex.length() > 12 ? hex.substring(0, 12) : hex));
            }
        }
        ViewChangeMessage unsigned = vb.build();
        byte[] vcSig = signBytes(canonicalizeViewChange(unsigned));
        ViewChangeMessage vcMsg = unsigned.toBuilder()
                .setSignature(ByteString.copyFrom(vcSig))
                .build();

        // Send to all nodes
        handleViewChange(vcMsg);
        if (attackEnabled && attackOmission) {
            System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not broadcasting ViewChange to peers for newView=" + newView);
        } else {
            for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
                int peerId = e.getKey();
                if (peerId == this.nodeId) continue;
                if (shouldDropOutboundTo(peerId)) continue;
                maybeDelay();
                try { e.getValue().viewChange(vcMsg); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send view-change to " + peerId + ": " + ex.getMessage()); }
            }
        }
    }

    private byte[] signViewChangeMessage(long newView, List<CollectedPreparations> proofs) {
        ViewChangeMessage.Builder vb = ViewChangeMessage.newBuilder()
                .setNewView(newView)
                .setReplicaId(this.nodeId)
                .addAllPreparedProofs(proofs);
        if (checkpointEnabled && lastStableCheckpointDigest != null && lastStableCheckpointSeq > 0) {
            CheckpointCertificate cert = buildStableCheckpointCertificate();
            if (cert != null) {
                vb.setStableCheckpoint(cert);
                String hex = bytesToHex(cert.getStateDigest().toByteArray());
                System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Attaching stable checkpoint to VC newView=" + newView + " seq=" + cert.getSequenceNumber() + " proofs=" + cert.getProofsCount() + " digest=" + (hex.length() > 12 ? hex.substring(0, 12) : hex));
            }
        }
        ViewChangeMessage tmp = vb.build();
        return signBytes(canonicalizeViewChange(tmp));
    }

    public void handleViewChange(ViewChangeMessage msg) {
        System.out.println("Node " + nodeId + ": Received view-change for view " +
                msg.getNewView() + " from node " + msg.getReplicaId());

        stateLock.lock();
        try {
            long newView = msg.getNewView();

            // Ignore old view changes
            if (newView <= currentView && !viewChangeInProgress) {
                System.out.println("Node " + nodeId + ": Ignoring old view-change for view " + newView);
                return;
            }

            // Verify signature
            int senderId = msg.getReplicaId();
            PublicKey senderKey = nodePublicKeys.get(senderId);
            if (senderKey == null) {
                System.err.println("Node " + nodeId + ": No public key for node " + senderId);
                return;
            }

            byte[] vcBytes = canonicalizeViewChange(msg);
            if (!SignatureUtil.verify(senderKey, vcBytes, msg.getSignature().toByteArray())) {
                System.err.println("Node " + nodeId + ": Invalid signature on view-change from " + senderId);
                return;
            }
            if (checkpointEnabled && msg.hasStableCheckpoint()) {
                CheckpointCertificate c = msg.getStableCheckpoint();
                String hex = bytesToHex(c.getStateDigest().toByteArray());
                System.out.println("[CHECKPOINTNG] Node " + nodeId + ": VC from n" + senderId + " has stable checkpoint seq=" + c.getSequenceNumber() + " proofs=" + c.getProofsCount() + " digest=" + (hex.length() > 12 ? hex.substring(0, 12) : hex));
            }

            // Store the view-change message
            viewChangeMessages.computeIfAbsent(newView, k -> ConcurrentHashMap.newKeySet()).add(msg);

            // If we learn about a higher view-change, sync with it
            if (newView > currentView) {
                if (!viewChangeInProgress || targetView < newView) {
                    // Sync with higher VC only if we have real pending work locally
                    if (hasPendingWorkUnsafe()) {
                        System.out.println("Node " + nodeId + ": Syncing with received view-change to view " + newView);
                        initiateViewChange(newView, "SYNC_ON_RECEIVED_VIEW_CHANGE");
                    } else {
                        System.out.println("Node " + nodeId + ": Ignoring VC sync to view " + newView + " (no pending work)");
                    }
                }
            }

            // Check if we're the new leader and have enough view-change messages
            int newLeaderId = (int) ((newView - 1) % n) + 1;
            if (newLeaderId == this.nodeId) {
                Set<ViewChangeMessage> vcMessages = viewChangeMessages.get(newView);
                if (vcMessages != null && vcMessages.size() >= (2 * f + 1)) {
                    System.out.println("Node " + nodeId + ": Received " + vcMessages.size() +
                            " view-change messages. Creating NEW-VIEW");
                    createAndSendNewView(newView, new ArrayList<>(vcMessages));
                }
            }
        } finally {
            stateLock.unlock();
        }
    }

    private boolean validatePreparedProof(CollectedPreparations prep) {
        List<PrepareMessage> prepares = prep.getPrepareMessagesList();
        if (prepares.size() < (2 * f + 1)) {
            return false;
        }
        Set<Integer> seen = new HashSet<>();
        for (PrepareMessage pm : prepares) {
            if (seen.contains(pm.getReplicaId())) {
                return false;
            }
            if (pm.getView() != prep.getView() ||
                pm.getSequenceNumber() != prep.getSequenceNumber() ||
                !pm.getRequestDigest().equals(prep.getRequestDigest())) {
                return false;
            }
            PublicKey pk = nodePublicKeys.get(pm.getReplicaId());
            if (pk == null) {
                return false;
            }
            byte[] prepareData = sigPrepare(prep.getView(), prep.getSequenceNumber(), pm.getReplicaId(), prep.getRequestDigest());
            byte[] prepareSig = pm.getSignature().toByteArray();
            if (!SignatureUtil.verify(pk, prepareData, prepareSig)) {
                return false;
            }
            seen.add(pm.getReplicaId());
        }
        return true;
    }

    private void createAndSendNewView(long newView, List<ViewChangeMessage> vcMessages) {
        System.out.println("Node " + nodeId + ": Creating NEW-VIEW for view " + newView);
        // If no prepared proofs across all VC messages and no local pending work, suppress empty NEW-VIEW churn
        if (vcMessages == null || vcMessages.size() < (2 * f + 1)) {
            System.err.println("Node " + nodeId + ": Not enough view-change messages to form NEW-VIEW");
            return;
        }
        // Choose best prepared proof per sequence and compute min-s, max-s
        Map<Long, CollectedPreparations> bestPrepared = new HashMap<>();
        long minSeq = Long.MAX_VALUE;
        long maxSeq = 0L;
        long cpMax = 0L;
        if (checkpointEnabled) {
            for (ViewChangeMessage vcMsg : vcMessages) {
                if (vcMsg.hasStableCheckpoint()) {
                    CheckpointCertificate cc = vcMsg.getStableCheckpoint();
                    boolean valid = validateCheckpointCertificate(cc);
                    String hex = bytesToHex(cc.getStateDigest().toByteArray());
                    System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Considering checkpoint from VC n" + vcMsg.getReplicaId() + 
                            " seq=" + cc.getSequenceNumber() + " proofs=" + cc.getProofsCount() + " valid=" + valid +
                            " digest=" + (hex.length() > 12 ? hex.substring(0, 12) : hex));
                    if (valid) {
                        if (cc.getSequenceNumber() > cpMax) cpMax = cc.getSequenceNumber();
                    }
                }
            }
            System.out.println("[CHECKPOINTNG] Node " + nodeId + ": NEW-VIEW computed cpMax=" + cpMax);
        }
        for (ViewChangeMessage vcMsg : vcMessages) {
            for (CollectedPreparations prep : vcMsg.getPreparedProofsList()) {
                if (!validatePreparedProof(prep)) {
                    System.err.println("Node " + nodeId + ": Skipping invalid prepared proof for seq=" + prep.getSequenceNumber());
                    continue;
                }
                long seq = prep.getSequenceNumber();
                CollectedPreparations current = bestPrepared.get(seq);
                if (current == null || prep.getView() > current.getView()) {
                    bestPrepared.put(seq, prep);
                }
                if (seq < minSeq) minSeq = seq;
                if (seq > maxSeq) maxSeq = seq;
            }
        }
        // Build the set O of PrePrepares to re-propose in the NEW-VIEW.
        // Always include at least the next-to-execute slot to ensure progress even without proofs.
        Map<Long, PrePrepareMessage> prePrepares = new HashMap<>();
        long startSeq;
        long endSeq;

        // Build backlog of unique, unexecuted client requests we can propose without proofs
        List<ClientRequest> allBacklog = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Map.Entry<ViewSeq, RequestState> e : requestLog.entrySet()) {
            RequestState rs = e.getValue();
            if (rs == null) continue;
            if (rs.getStatus().ordinal() >= RequestStatus.EXECUTED.ordinal()) continue;
            ClientRequest r = rs.getRequest();
            if (r == null || r == ClientRequest.getDefaultInstance()) continue;
            if (e.getKey().seq <= lastExecutedSeq) continue;
            String rk = r.getClientId() + ":" + r.getTimestamp();
            if (seen.add(rk)) {
                allBacklog.add(r);
            }
        }
        if (pendingClientRequestBodies != null && !pendingClientRequestBodies.isEmpty()) {
            for (ClientRequest r : pendingClientRequestBodies.values()) {
                if (r == null || r == ClientRequest.getDefaultInstance()) continue;
                String rk = r.getClientId() + ":" + r.getTimestamp();
                if (seen.add(rk)) {
                    allBacklog.add(r);
                }
            }
        }
        if (!allBacklog.isEmpty()) {
            allBacklog.sort(Comparator.comparingLong(ClientRequest::getTimestamp));
        }

        // Exclude any backlog entries that are already covered by prepared proofs (same digest)
        Set<ByteString> proofDigests = new HashSet<>();
        for (CollectedPreparations cp : bestPrepared.values()) {
            proofDigests.add(cp.getRequestDigest());
        }
        List<ClientRequest> nvBacklog = new ArrayList<>();
        for (ClientRequest r : allBacklog) {
            ByteString d = ByteString.copyFrom(computeDigest(r));
            if (!proofDigests.contains(d)) {
                nvBacklog.add(r);
            }
        }

        startSeq = Math.max(lastExecutedSeq + 1, cpMax + 1);
        // Ensure we don't skip any prepared proofs when the local leader already executed them
        if (minSeq != Long.MAX_VALUE && startSeq > minSeq) {
            startSeq = minSeq;
        }
        long backlogStart;
        if (minSeq == Long.MAX_VALUE) {
            // No proofs at all
            backlogStart = startSeq;
            endSeq = nvBacklog.isEmpty() ? startSeq : (startSeq + nvBacklog.size() - 1);
        } else {
            // Some proofs exist; include them up to maxSeq, then append backlog afterward
            backlogStart = maxSeq + 1;
            endSeq = maxSeq + nvBacklog.size();
            if (endSeq < startSeq) {
                endSeq = startSeq; // safety
            }
        }
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": NEW-VIEW proposal window [" + startSeq + ".." + endSeq + "] (lastExecuted=" + lastExecutedSeq + ")");
        // Record the planned window for this new view so all replicas can print full ranges
        Long minKnownNV = viewMinSeq.get(newView);
        if (minKnownNV == null || startSeq < minKnownNV) { viewMinSeq.put(newView, startSeq); }
        Long maxKnownNV = viewMaxSeq.get(newView);
        if (maxKnownNV == null || endSeq > maxKnownNV) { viewMaxSeq.put(newView, endSeq); }

        // Construct O with PrePrepare for every sequence in [startSeq..endSeq]
        ByteString nullDigest = ByteString.copyFrom(computeDigest(ClientRequest.getDefaultInstance()));

        for (long seq = startSeq; seq <= endSeq; seq++) {
            CollectedPreparations proof = bestPrepared.get(seq);
            ByteString digest;
            ClientRequest ppRequest = ClientRequest.getDefaultInstance();
            if (proof != null) {
                digest = proof.getRequestDigest();
                // First check if the proof itself contains the request
                if (proof.hasRequest() && proof.getRequest() != ClientRequest.getDefaultInstance()) {
                    ppRequest = proof.getRequest();
                    System.out.println("Node " + nodeId + ": Using request from proof for seq=" + seq + " in NEW-VIEW");
                } else {
                    // Fall back to checking our local log (any view)
                    RequestState rs = getBestForSeqUnsafe(seq);
                    if (rs != null && rs.getRequest() != null && rs.getRequest() != ClientRequest.getDefaultInstance()) {
                        ByteString localDigest = ByteString.copyFrom(computeDigest(rs.getRequest()));
                        if (localDigest.equals(digest)) {
                            ppRequest = rs.getRequest();
                            System.out.println("Node " + nodeId + ": Using local request for seq=" + seq + " in NEW-VIEW");
                        }
                    }
                }

                if (ppRequest == ClientRequest.getDefaultInstance()) {
                    System.out.println("Node " + nodeId + ": WARNING - No request content available for seq=" + seq + " in NEW-VIEW");
                }
            } else {
                ClientRequest candidate = null;
                int idx = (int)(seq - backlogStart);
                if (idx >= 0 && idx < nvBacklog.size()) {
                    candidate = nvBacklog.get(idx);
                }
                if (candidate != null) {
                    byte[] digb = computeDigest(candidate);
                    digest = ByteString.copyFrom(digb);
                    ppRequest = candidate;
                } else {
                    digest = nullDigest;
                    ppRequest = ClientRequest.getDefaultInstance();
                }
            }
            PrePrepareMessage pp = PrePrepareMessage.newBuilder()
                    .setReplicaId(this.nodeId)
                    .setView(newView)
                    .setSequenceNumber(seq)
                    .setRequestDigest(digest)
                    .setRequest(ppRequest)
                    .setSignature(ByteString.copyFrom(signBytes(sigPrePrepare(newView, seq, this.nodeId, digest))))
                    .build();
            prePrepares.put(seq, pp);
        }
        byte[] nvCanonical = canonicalizeNewView(newView, vcMessages, prePrepares.values());
        byte[] nvSignature = signBytes(nvCanonical);

        NewViewMessage newViewMsg = NewViewMessage.newBuilder()
                .setNewView(newView)
                .addAllViewChangeMessages(vcMessages)
                .addAllPrePrepareMessages(prePrepares.values())
                .setSignature(ByteString.copyFrom(nvSignature))
                .build();
        handleNewView(newViewMsg);
        if (attackEnabled && attackOmission) {
            System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] OMISSION: not broadcasting NEW-VIEW for view=" + newView);
        } else {
            for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
                int peerId = e.getKey();
                if (peerId == this.nodeId) continue;
                if (shouldDropOutboundTo(peerId)) continue;
                maybeDelay();
                try { e.getValue().newView(newViewMsg); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send new-view to " + peerId + ": " + ex.getMessage()); }
            }
        }
    }

    public void handleNewView(NewViewMessage msg) {
        stateLock.lock();
        try {
            long newView = msg.getNewView();
            System.out.println("Node " + nodeId + ": Received NEW-VIEW for view " + newView);

            // Ignore regression to older views
            if (newView < currentView) {
                System.out.println("Node " + nodeId + ": Ignoring NEW-VIEW for older view " + newView + " (current=" + currentView + ")");
                return;
            }

            // Verify it's from the correct new leader
            int expectedLeader = (int) ((newView - 1) % n) + 1;
            PublicKey leaderKey = nodePublicKeys.get(expectedLeader);
            if (leaderKey == null) {
                System.err.println("Node " + nodeId + ": No public key for new leader " + expectedLeader);
                return;
            }
            byte[] nvBytes = canonicalizeNewView(msg);
            if (!SignatureUtil.verify(leaderKey, nvBytes, msg.getSignature().toByteArray())) {
                System.err.println("Node " + nodeId + ": Invalid NEW-VIEW signature");
                return;
            }
            if (msg.getViewChangeMessagesCount() < (2 * f + 1)) {
                System.err.println("Node " + nodeId + ": NEW-VIEW has insufficient view-change messages");
                return;
            }

            // Verify included ViewChange messages signatures, uniqueness, and newView equality
            Set<Integer> vcSenders = new HashSet<>();
            for (ViewChangeMessage vc : msg.getViewChangeMessagesList()) {
                if (vc.getNewView() != newView) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains a VC for a different view " + vc.getNewView());
                    return;
                }
                PublicKey senderKey = nodePublicKeys.get(vc.getReplicaId());
                if (senderKey == null) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains VC from unknown replica " + vc.getReplicaId());
                    return;
                }
                byte[] vcBytes = canonicalizeViewChange(vc);
                if (!SignatureUtil.verify(senderKey, vcBytes, vc.getSignature().toByteArray())) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains VC with INVALID signature from replica " + vc.getReplicaId());
                    return;
                }
                if (!vcSenders.add(vc.getReplicaId())) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains duplicate VC from replica " + vc.getReplicaId());
                    return;
                }
            }
            if (vcSenders.size() < (2 * f + 1)) {
                System.err.println("Node " + nodeId + ": NEW-VIEW does not include 2f+1 unique VC senders");
                return;
            }

            // Gather valid prepared proof digests per sequence
            Map<Long, Set<ByteString>> validProofDigestsBySeq = new HashMap<>();
            for (ViewChangeMessage vc : msg.getViewChangeMessagesList()) {
                for (CollectedPreparations prep : vc.getPreparedProofsList()) {
                    if (validatePreparedProof(prep)) {
                        validProofDigestsBySeq
                                .computeIfAbsent(prep.getSequenceNumber(), k -> new HashSet<>())
                                .add(prep.getRequestDigest());
                    }
                }
            }

            // Verify PrePrepare headers, signatures, and that digest is in a valid proof if one exists
            for (PrePrepareMessage pp : msg.getPrePrepareMessagesList()) {
                if (pp.getView() != newView || pp.getReplicaId() != expectedLeader) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains invalid PrePrepare header for seq=" + pp.getSequenceNumber());
                    return;
                }
                byte[] ppData = sigPrePrepare(pp.getView(), pp.getSequenceNumber(), pp.getReplicaId(), pp.getRequestDigest());
                if (!SignatureUtil.verify(leaderKey, ppData, pp.getSignature().toByteArray())) {
                    System.err.println("Node " + nodeId + ": NEW-VIEW contains PrePrepare with INVALID signature for seq=" + pp.getSequenceNumber());
                    return;
                }
                Set<ByteString> allowed = validProofDigestsBySeq.get(pp.getSequenceNumber());
                if (allowed != null) {
                    if (!allowed.contains(pp.getRequestDigest())) {
                        System.err.println("Node " + nodeId + ": NEW-VIEW PrePrepare for seq=" + pp.getSequenceNumber() + " not in valid prepared proofs");
                        return;
                    }
                }
            }

            // Track the received NEW-VIEW window for logging completeness
            long nvMin = Long.MAX_VALUE, nvMax = 0L;
            for (PrePrepareMessage pp : msg.getPrePrepareMessagesList()) {
                long s = pp.getSequenceNumber();
                if (s < nvMin) nvMin = s;
                if (s > nvMax) nvMax = s;
            }
            if (nvMin != Long.MAX_VALUE) {
                Long curMin = viewMinSeq.get(newView);
                if (curMin == null || nvMin < curMin) viewMinSeq.put(newView, nvMin);
                Long curMax = viewMaxSeq.get(newView);
                if (curMax == null || nvMax > curMax) viewMaxSeq.put(newView, nvMax);
            }

            // Cancel all timers from the previous view before switching
            timerManager.reset();
            newViewMessages.add(msg);
            allNewViewMessages.add(msg);
            this.currentView = newView;
            this.viewChangeInProgress = false;
            // Drop stale pending client requests from prior view to avoid perpetual VC triggers
            this.pendingClientRequests.clear();
            long maxSeqInNv = 0;
            for (PrePrepareMessage pp : msg.getPrePrepareMessagesList()) {
                if (pp.getSequenceNumber() > maxSeqInNv) {
                    maxSeqInNv = pp.getSequenceNumber();
                }
            }
            if (maxSeqInNv > this.lastSequenceNumber) {
                this.lastSequenceNumber = maxSeqInNv;
            }
            viewChangeMessages.clear();
            // Always start timer in new view if we're not the leader
            // (need to detect if new leader is also faulty)
            if (!isLeader()) {
                timerManager.startViewTimer(this.currentView);
                System.out.println("Node " + nodeId + ": Started view timer for new view " + this.currentView);
            }
            for (PrePrepareMessage pp : msg.getPrePrepareMessagesList()) {
                long seq = pp.getSequenceNumber();
                RequestState existing = getState(newView, seq);
                if (existing == null) {
                    existing = getBestForSeqUnsafe(seq);
                }
                if (existing != null) {
                    if (existing.getStatus() == RequestStatus.EXECUTED) {
                        ByteString existingDigest = existing.getRequestDigest();
                        if (existingDigest == null) {
                            ClientRequest existingReq = existing.getRequest();
                            if (existingReq != null && existingReq != ClientRequest.getDefaultInstance()) {
                                existingDigest = ByteString.copyFrom(computeDigest(existingReq));
                                existing.setRequestDigestIfMissing(existingDigest);
                            }
                        }
                        if (existingDigest != null) {
                            if (!existingDigest.equals(pp.getRequestDigest())) {
                                System.err.println("Node " + nodeId + ": Ignoring NEW-VIEW PrePrepare for seq=" + seq + " — digest mismatch with executed entry");
                                continue;
                            } else {
                                System.out.println("Node " + nodeId + ": NEW-VIEW re-certifying already executed seq=" + seq + " to help lagging replicas");
                            }
                        }
                    }
                    if (existing.getStatus().ordinal() < RequestStatus.EXECUTED.ordinal()) {
                        existing.clearVotes();
                        existing.setStatus(RequestStatus.PRE_PREPARED);
                    }
                }

                System.out.println("Node " + nodeId + ": Processing pre-prepare from NEW-VIEW for seq=" +
                        pp.getSequenceNumber());
                // Backfill request if we had executed via proofs before seeing the request
                if (pp.getRequest() != null && pp.getRequest() != ClientRequest.getDefaultInstance()) {
                    byte[] dig = computeDigest(pp.getRequest());
                    if (ByteString.copyFrom(dig).equals(pp.getRequestDigest())) {
                        RequestState rs = getState(pp.getView(), pp.getSequenceNumber());
                        if (rs != null && (rs.getRequest() == null || rs.getRequest() == ClientRequest.getDefaultInstance())) {
                            rs.fillRequestIfMissing(pp.getRequest());
                            String rk = pp.getRequest().getClientId() + ":" + pp.getRequest().getTimestamp();
                            trackClientRequestUnsafe(rk, pp.getSequenceNumber());
                            System.out.println("Node " + nodeId + ": Backfilled request for seq=" + pp.getSequenceNumber() + " from NEW-VIEW");
                        }
                    }
                }
                handlePrePrepare(pp);
            }

            System.out.println("Node " + nodeId + ": Successfully entered view " + newView);

            // After entering new view, attempt strict in-order execution from the next expected sequence
            System.out.println("Node " + nodeId + ": Attempting in-order execution after view change");
            tryExecuteInOrderUnsafe();

        } finally {
            stateLock.unlock();
        }
    }

    /**
     * Sends a signed reply back to the client after execution.
     */
    private void sendReplyToClient(ClientRequest request, boolean success, String errorMessage) {
        // Build the reply
        ClientReply.Builder replyBuilder = ClientReply.newBuilder()
                .setSuccess(success)
                .setView(currentView)
                .setTimestamp(request.getTimestamp())
                .setClientId(request.getClientId())
                .setReplicaId(this.nodeId);

        if (!success && !errorMessage.isEmpty()) {
            replyBuilder.setErrorMessage(errorMessage);
        }

        if (success) {
            if (request.hasBalance()) {
                long balance = stateMachine.getBalance(request.getBalance().getAccountId());
                replyBuilder.setBalanceAmount(balance);
            } else if (isBenchmarkEnabled && request.hasSbBalance()) {
                long balance = stateMachine.sbGetCombinedBalance(request.getSbBalance().getAccountId());
                replyBuilder.setBalanceAmount(balance);
            }
        }

        // Sign the reply
        String dataToSign = request.getClientId() + ":" + request.getTimestamp() + ":" +
                currentView + ":" + success + ":" + this.nodeId;
        byte[] signature = signBytes(dataToSign.getBytes());
        replyBuilder.setSignature(ByteString.copyFrom(signature));

        ClientReply reply = replyBuilder.build();

        // Send asynchronously to avoid blocking execution
        new Thread(() -> {
            try {
                String clientManagerAddress = "localhost:60000";
                ManagedChannel channel = ManagedChannelBuilder.forTarget(clientManagerAddress)
                        .usePlaintext()
                        .build();

                ClientReplyServiceGrpc.ClientReplyServiceBlockingStub stub =
                        ClientReplyServiceGrpc.newBlockingStub(channel);

                stub.sendReply(reply);
                System.out.println("Node " + nodeId + ": Sent reply to client " +
                        request.getClientId() + " for timestamp " + request.getTimestamp());

                channel.shutdown();
                channel.awaitTermination(1, TimeUnit.SECONDS);
            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": Failed to send reply to client: " +
                        e.getMessage());
            }
        }).start();
    }


    // Utility and Print Functions

    public boolean isLeader() {
        return getLeaderId() == this.nodeId;
    }

    public int getLeaderId() {
        // Corrected for 1-based indexing (View 1 = Leader 1)
        return (int) ((currentView - 1) % n) + 1;
    }

    public int getNodeId() {
        return this.nodeId;
    }

    private byte[] computeDigest(ClientRequest request) {
        try {
            byte[] requestBytes = request.toByteArray();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(requestBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 Algorithm Not Found", e);
        }
    }

    private byte[] signBytes(byte[] data) {
        byte[] sig = SignatureUtil.sign(this.privateKey, data);
        if (attackEnabled && attackSign) {
            if (sig != null && sig.length > 0) {
                String kind = "UNKNOWN";
                try {
                    String s = new String(data);
                    int i = s.indexOf(":");
                    if (i > 0) kind = s.substring(0, i);
                } catch (Exception ignored) {}
                System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] SIGN attack: corrupting signature for " + kind);
                sig[0] ^= 0x01;
            }
        }
        return sig;
    }

    private byte[] sigPrePrepare(long view, long seq, int replicaId, ByteString digest) {
        String s = "PREPREPARE:" + view + ":" + seq + ":" + replicaId + ":" + bytesToHex(digest.toByteArray());
        return s.getBytes();
    }

    private byte[] sigPrepare(long view, long seq, int replicaId, ByteString digest) {
        String s = "PREPARE:" + view + ":" + seq + ":" + replicaId + ":" + bytesToHex(digest.toByteArray());
        return s.getBytes();
    }

    private byte[] sigCommit(long view, long seq, int replicaId, ByteString digest) {
        String s = "COMMIT:" + view + ":" + seq + ":" + replicaId + ":" + bytesToHex(digest.toByteArray());
        return s.getBytes();
    }

    private byte[] sigCollectedPreparations(long view, long seq, ByteString digest) {
        String s = "CP:" + view + ":" + seq + ":" + bytesToHex(digest.toByteArray());
        return s.getBytes();
    }

    private byte[] sigCollectedCommits(long view, long seq, ByteString digest) {
        String s = "CC:" + view + ":" + seq + ":" + bytesToHex(digest.toByteArray());
        return s.getBytes();
    }

    private byte[] sigCheckpoint(long seq, int replicaId, ByteString stateDigest) {
        String s = "CKPT:" + seq + ":" + replicaId + ":" + bytesToHex(stateDigest.toByteArray());
        return s.getBytes();
    }

    private byte[] canonicalizeViewChange(ViewChangeMessage msg) {
        StringBuilder sb = new StringBuilder();
        sb.append("VC:").append(msg.getNewView()).append(":").append(msg.getReplicaId()).append("|");
        List<CollectedPreparations> proofs = new ArrayList<>(msg.getPreparedProofsList());
        proofs.sort((a, b) -> {
            int c = Long.compare(a.getSequenceNumber(), b.getSequenceNumber());
            if (c != 0) return c;
            c = Long.compare(a.getView(), b.getView());
            if (c != 0) return c;
            String da = bytesToHex(a.getRequestDigest().toByteArray());
            String db = bytesToHex(b.getRequestDigest().toByteArray());
            return da.compareTo(db);
        });
        for (CollectedPreparations p : proofs) {
            sb.append("pv:").append(p.getView()).append(":").append(p.getSequenceNumber()).append(":")
                    .append(bytesToHex(p.getRequestDigest().toByteArray())).append("|");
            List<PrepareMessage> prepares = new ArrayList<>(p.getPrepareMessagesList());
            prepares.sort(Comparator.comparingInt(PrepareMessage::getReplicaId));
            for (PrepareMessage pm : prepares) {
                sb.append("prep:").append(pm.getView()).append(":").append(pm.getSequenceNumber()).append(":")
                        .append(pm.getReplicaId()).append(":")
                        .append(bytesToHex(p.getRequestDigest().toByteArray())).append("|");
            }
            sb.append("|");
        }
        if (msg.hasStableCheckpoint()) {
            CheckpointCertificate c = msg.getStableCheckpoint();
            sb.append("ck:")
                    .append(c.getSequenceNumber()).append(":")
                    .append(bytesToHex(c.getStateDigest().toByteArray()))
                    .append("|");
            List<CheckpointMessage> cps = new ArrayList<>(c.getProofsList());
            cps.sort(Comparator.comparingInt(CheckpointMessage::getReplicaId));
            for (CheckpointMessage cm : cps) {
                sb.append("cmsg:")
                        .append(cm.getReplicaId()).append(":")
                        .append(cm.getSequenceNumber()).append(":")
                        .append(bytesToHex(cm.getStateDigest().toByteArray()))
                        .append("|");
            }
        }
        return sb.toString().getBytes();
    }

    private byte[] canonicalizeNewView(long newView, List<ViewChangeMessage> vcs, Collection<PrePrepareMessage> pps) {
        StringBuilder sb = new StringBuilder();
        sb.append("NV:").append(newView).append("|");
        List<ViewChangeMessage> vcList = new ArrayList<>(vcs);
        vcList.sort(Comparator.comparingInt(ViewChangeMessage::getReplicaId));
        for (ViewChangeMessage vc : vcList) {
            sb.append(new String(canonicalizeViewChange(vc))).append("|");
        }
        List<PrePrepareMessage> ppList = new ArrayList<>(pps);
        ppList.sort(Comparator.comparingLong(PrePrepareMessage::getSequenceNumber));
        for (PrePrepareMessage pp : ppList) {
            sb.append("pp:").append(pp.getView()).append(":").append(pp.getSequenceNumber()).append(":")
                    .append(pp.getReplicaId()).append(":")
                    .append(bytesToHex(pp.getRequestDigest().toByteArray())).append("|");
        }
        return sb.toString().getBytes();
    }

    private byte[] canonicalizeNewView(NewViewMessage msg) {
        return canonicalizeNewView(
                msg.getNewView(),
                msg.getViewChangeMessagesList(),
                msg.getPrePrepareMessagesList()
        );
    }

    private byte[] canonicalizeCollectedCommits(CollectedCommits msg) {
        StringBuilder sb = new StringBuilder();
        sb.append("CC:")
                .append(msg.getView()).append(":")
                .append(msg.getSequenceNumber()).append(":")
                .append(bytesToHex(msg.getRequestDigest().toByteArray()))
                .append("|");
        List<CommitMessage> commits = new ArrayList<>(msg.getCommitMessagesList());
        commits.sort(Comparator.comparingInt(CommitMessage::getReplicaId));
        for (CommitMessage cm : commits) {
            sb.append("cm:")
                    .append(cm.getView()).append(":")
                    .append(cm.getSequenceNumber()).append(":")
                    .append(cm.getReplicaId()).append(":")
                    .append(bytesToHex(cm.getRequestDigest().toByteArray()))
                    .append("|");
        }
        return sb.toString().getBytes();
    }

    // Checkpointing
    private ByteString computeStateDigest() {
        Map<String, Long> balances = stateMachine.getAllBalances();
        List<String> keys = new ArrayList<>(balances.keySet());
        Collections.sort(keys);
        StringBuilder sb = new StringBuilder();
        for (String k : keys) {
            sb.append(k).append(":").append(balances.get(k)).append("|");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return ByteString.copyFrom(digest.digest(sb.toString().getBytes()));
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    private void maybeTriggerCheckpoint(long executedSeq) {
        if (!checkpointEnabled) return;
        if (executedSeq <= 0) return;
        if ((executedSeq % checkpointInterval) != 0) return;

        long seq = executedSeq;
        ByteString stateDig = computeStateDigest();
        String dHex = bytesToHex(stateDig.toByteArray());
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Triggering checkpoint at seq=" + seq + " interval=" + checkpointInterval + " digest=" + (dHex.length() > 12 ? dHex.substring(0, 12) : dHex));
        CheckpointMessage cp = CheckpointMessage.newBuilder()
                .setReplicaId(this.nodeId)
                .setSequenceNumber(seq)
                .setStateDigest(stateDig)
                .setSignature(ByteString.copyFrom(signBytes(sigCheckpoint(seq, this.nodeId, stateDig))))
                .build();

        // Process locally
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Processing local checkpoint seq=" + seq);
        handleSendCheckpoint(cp);

        // Broadcast to peers
        for (Map.Entry<Integer, NodeServiceGrpc.NodeServiceBlockingStub> e : peerStubs.entrySet()) {
            int peerId = e.getKey();
            if (peerId == this.nodeId) continue;
            if (shouldDropOutboundTo(peerId)) continue;
            maybeDelay();
            System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Sending checkpoint seq=" + seq + " to peer " + peerId);
            try { e.getValue().sendCheckpoint(cp); } catch (Exception ex) { System.err.println("Node " + nodeId + ": Failed to send Checkpoint to " + peerId + ": " + ex.getMessage()); }
        }
    }

    public void handleSendCheckpoint(CheckpointMessage msg) {
        if (!checkpointEnabled) return;
        int senderId = msg.getReplicaId();
        String digHex = bytesToHex(msg.getStateDigest().toByteArray());
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Received CHECKPOINT from n" + senderId + " for seq=" + msg.getSequenceNumber() + " digest=" + (digHex.length() > 12 ? digHex.substring(0, 12) : digHex));
        PublicKey pk = nodePublicKeys.get(senderId);
        if (pk == null) { System.err.println("Node " + nodeId + ": Discarding Checkpoint - unknown sender " + senderId); return; }
        byte[] data = sigCheckpoint(msg.getSequenceNumber(), senderId, msg.getStateDigest());
        if (!SignatureUtil.verify(pk, data, msg.getSignature().toByteArray())) {
            System.err.println("Node " + nodeId + ": Discarding Checkpoint - INVALID signature from " + senderId);
            return;
        }
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Checkpoint signature verified for sender n" + senderId + ", seq=" + msg.getSequenceNumber());

        long seq = msg.getSequenceNumber();
        ByteString dig = msg.getStateDigest();
        checkpointProofs
                .computeIfAbsent(seq, k -> new ConcurrentHashMap<>())
                .computeIfAbsent(dig, k -> new ConcurrentHashMap<>())
                .put(senderId, msg);

        Map<Integer, CheckpointMessage> proofs = checkpointProofs.get(seq).get(dig);
        int count = (proofs == null) ? 0 : proofs.size();
        System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Collected proofs for seq=" + seq + " now=" + count + "/" + (2 * f + 1));
        if (proofs != null && proofs.size() >= (2 * f + 1)) {
            if (seq >= lastStableCheckpointSeq) {
                lastStableCheckpointSeq = seq;
                lastStableCheckpointDigest = dig;
                System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Stable checkpoint ESTABLISHED at seq=" + seq + " with " + proofs.size() + " proofs");
            }
        } else {
            int needed = (2 * f + 1) - count;
            System.out.println("[CHECKPOINTNG] Node " + nodeId + ": Waiting for " + needed + " more proofs to stabilize seq=" + seq);
        }
    }

    private CheckpointCertificate buildStableCheckpointCertificate() {
        if (lastStableCheckpointSeq <= 0 || lastStableCheckpointDigest == null) return null;
        Map<ByteString, Map<Integer, CheckpointMessage>> byDigest = checkpointProofs.get(lastStableCheckpointSeq);
        if (byDigest == null) return null;
        Map<Integer, CheckpointMessage> proofs = byDigest.get(lastStableCheckpointDigest);
        if (proofs == null || proofs.size() < (2 * f + 1)) return null;
        CheckpointCertificate.Builder b = CheckpointCertificate.newBuilder()
                .setSequenceNumber(lastStableCheckpointSeq)
                .setStateDigest(lastStableCheckpointDigest);
        List<Integer> ids = new ArrayList<>(proofs.keySet());
        Collections.sort(ids);
        for (Integer id : ids) { b.addProofs(proofs.get(id)); }
        return b.build();
    }

    private boolean validateCheckpointCertificate(CheckpointCertificate cert) {
        if (cert == null) return false;
        long seq = cert.getSequenceNumber();
        ByteString dig = cert.getStateDigest();
        Set<Integer> uniq = new HashSet<>();
        for (CheckpointMessage cm : cert.getProofsList()) {
            if (cm.getSequenceNumber() != seq) return false;
            if (!cm.getStateDigest().equals(dig)) return false;
            if (!uniq.add(cm.getReplicaId())) return false;
            PublicKey pk = nodePublicKeys.get(cm.getReplicaId());
            if (pk == null) return false;
            byte[] data = sigCheckpoint(cm.getSequenceNumber(), cm.getReplicaId(), cm.getStateDigest());
            if (!SignatureUtil.verify(pk, data, cm.getSignature().toByteArray())) return false;
        }
        return uniq.size() >= (2 * f + 1);
    }

    // Attempt to backfill a placeholder RequestState by matching its digest to any known request
    private void maybeBackfillFromDigest(RequestState target) {
        if (target == null) return;
        ClientRequest cur = target.getRequest();
        if (cur != null && cur != ClientRequest.getDefaultInstance()) return; // already filled
        ByteString d = target.getRequestDigest();
        if (d == null) return;

        ClientRequest donor = null;
        for (Map.Entry<ViewSeq, RequestState> e : requestLog.entrySet()) {
            RequestState s = e.getValue();
            if (s == null || s == target) continue;
            ClientRequest r = s.getRequest();
            if (r == null || r == ClientRequest.getDefaultInstance()) continue;
            ByteString sd = s.getRequestDigest();
            if (sd == null) {
                sd = ByteString.copyFrom(computeDigest(r));
                s.setRequestDigestIfMissing(sd);
            }
            if (sd.equals(d)) {
                donor = r;
                break;
            }
        }

        // Fallback - check any pending client request bodies (received by backups) for a digest match
        if (donor == null && pendingClientRequestBodies != null && !pendingClientRequestBodies.isEmpty()) {
            for (Map.Entry<String, ClientRequest> e : pendingClientRequestBodies.entrySet()) {
                ClientRequest r = e.getValue();
                if (r == null || r == ClientRequest.getDefaultInstance()) continue;
                ByteString sd = ByteString.copyFrom(computeDigest(r));
                if (sd.equals(d)) {
                    donor = r;
                    break;
                }
            }
        }

        if (donor != null) {
            target.fillRequestIfMissing(donor);
            // Update processed map for the target sequence if we can find it
            long seqTarget = -1L;
            for (Map.Entry<ViewSeq, RequestState> e : requestLog.entrySet()) {
                if (e.getValue() == target) { seqTarget = e.getKey().seq; break; }
            }
            if (seqTarget != -1L) {
                String rkey = donor.getClientId() + ":" + donor.getTimestamp();
                trackClientRequestUnsafe(rkey, seqTarget);
            }
        }
    }

    private void trackClientRequestUnsafe(String requestKey, long seq) {
        Long existing = processedClientRequests.get(requestKey);
        if (existing == null || existing == seq) {
            processedClientRequests.put(requestKey, seq);
            return;
        }
        RequestState prior = getBestForSeqUnsafe(existing);
        if (prior == null || prior.getStatus().ordinal() < RequestStatus.EXECUTED.ordinal()) {
            System.out.println("Node " + nodeId + ": Updating tracked sequence for request " + requestKey +
                    " from seq=" + existing + " to seq=" + seq);
            processedClientRequests.put(requestKey, seq);
        }
    }

    private void execute(long seq) {
        if (!stateLock.isHeldByCurrentThread()) {
            System.err.println("Node " + nodeId + ": CRITICAL ERROR - execute called without holding lock for seq=" + seq);
        }
        // Enforce strict in-order execution: only execute the next expected sequence
        if (seq != lastExecutedSeq + 1) {
            System.out.println("Node " + nodeId + ": Deferring out-of-order execution for seq=" + seq + "; waiting for seq=" + (lastExecutedSeq + 1));
            return;
        }

        RequestState rs = getBestForSeqUnsafe(seq);
        if (rs == null) {
            System.err.println("Node " + nodeId + ": Cannot execute seq=" + seq + ". RequestState not found.");
            return;
        }

        if (rs.getStatus() == RequestStatus.EXECUTED) {
            return;
        }

        if (rs.getStatus().ordinal() < RequestStatus.COMMITTED.ordinal()) {
            System.err.println("Node " + nodeId + ": Attempted to execute seq=" + seq +
                    " but status is only " + rs.getStatus());
            return;
        }

        ClientRequest req = rs.getRequest();
        if (req == null || req == ClientRequest.getDefaultInstance()) {
            maybeBackfillFromDigest(rs);
            req = rs.getRequest();
        }
        if (req == null || req == ClientRequest.getDefaultInstance()) {
            ByteString nullDigest = ByteString.copyFrom(computeDigest(ClientRequest.getDefaultInstance()));
            ByteString d = rs.getRequestDigest();
            if (d == null) {
                // Unknown digest and no content; cannot execute yet
                System.out.println("Node " + nodeId + ": Deferring execution for seq=" + seq + " until digest/content is available");
                timerManager.ensureViewTimer(currentView);
                return;
            }
            if (!d.equals(nullDigest)) {
                System.out.println("Node " + nodeId + ": Deferring execution for seq=" + seq + " until request content is available (non-NOOP digest)");
                // Ensure a view timer is running, but do not reset if already active
                timerManager.ensureViewTimer(currentView);
                return;
            }
            // Explicit NO-OP digest: safe to execute NO-OP
            System.out.println("Node " + nodeId + ": Executing NO-OP for seq=" + seq);
            rs.setStatus(RequestStatus.EXECUTED);
            lastExecutedSeq = seq;
            if (hasPendingWorkUnsafe()) {
                timerManager.startViewTimer(currentView);
            } else {
                timerManager.cancelViewTimer();
            }
            return;
        }

        String execKey = req.getClientId() + ":" + req.getTimestamp();
        Long firstSeq = processedClientRequests.get(execKey);
        if (firstSeq != null && firstSeq != seq) {
            RequestState prior = getBestForSeqUnsafe(firstSeq);
            if (prior == null || prior.getStatus().ordinal() < RequestStatus.EXECUTED.ordinal()) {
                trackClientRequestUnsafe(execKey, seq);
                firstSeq = seq;
            } else {
                System.out.println("Node " + nodeId + ": Skipping duplicate execution for seq=" + seq + " (already executed at seq=" + firstSeq + ")");
                rs.setStatus(RequestStatus.EXECUTED);
                // Advance pointer only if this duplicate is exactly the next in order
                if (seq == lastExecutedSeq + 1) {
                    lastExecutedSeq = seq;
                }
                if (hasPendingWorkUnsafe()) {
                    timerManager.startViewTimer(currentView);
                } else {
                    timerManager.cancelViewTimer();
                }
                return;
            }
        }

        boolean success = false;
        String errorMessage = "";

        if (req.hasTransfer()) {
            String from = req.getTransfer().getSenderId();
            String to = req.getTransfer().getReceiverId();
            long amount = req.getTransfer().getAmount();

            // Execute transfer through state machine
            StateMachine.TransactionResult result = stateMachine.executeTransfer(
                    from, to, amount, seq, currentView
            );

            success = result.success();
            errorMessage = result.errorMessage();

            // Send reply to client
            sendReplyToClient(req, success, errorMessage);

        } else if (req.hasBalance()) {
            // Balance requests don't modify state, just mark as executed
            System.out.println("Node " + nodeId + ": Marked balance request seq=" + seq + " as executed.");
            success = true;
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbDepositChecking()) {
            String a = req.getSbDepositChecking().getAccountId();
            long amount = req.getSbDepositChecking().getAmount();
            StateMachine.TransactionResult result = stateMachine.sbDepositChecking(a, amount, seq, currentView);
            success = result.success();
            errorMessage = result.errorMessage();
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbTransactSavings()) {
            String a = req.getSbTransactSavings().getAccountId();
            long amount = req.getSbTransactSavings().getAmount();
            StateMachine.TransactionResult result = stateMachine.sbTransactSavings(a, amount, seq, currentView);
            success = result.success();
            errorMessage = result.errorMessage();
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbWriteCheck()) {
            String a = req.getSbWriteCheck().getAccountId();
            long amount = req.getSbWriteCheck().getAmount();
            StateMachine.TransactionResult result = stateMachine.sbWriteCheck(a, amount, seq, currentView);
            success = result.success();
            errorMessage = result.errorMessage();
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbSendPayment()) {
            String from = req.getSbSendPayment().getFromId();
            String to = req.getSbSendPayment().getToId();
            long amount = req.getSbSendPayment().getAmount();
            StateMachine.TransactionResult result = stateMachine.sbSendPayment(from, to, amount, seq, currentView);
            success = result.success();
            errorMessage = result.errorMessage();
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbAmalgamate()) {
            String from = req.getSbAmalgamate().getFromId();
            String to = req.getSbAmalgamate().getToId();
            StateMachine.TransactionResult result = stateMachine.sbAmalgamate(from, to, seq, currentView);
            success = result.success();
            errorMessage = result.errorMessage();
            sendReplyToClient(req, success, errorMessage);
        } else if (isBenchmarkEnabled && req.hasSbBalance()) {
            // Treat SB balance as no-op state change but reply with current combined balance
            System.out.println("Node " + nodeId + ": Marked SB balance request seq=" + seq + " as executed.");
            success = true;
            sendReplyToClient(req, success, errorMessage);
        } else {
            System.err.println("Node " + nodeId + ": Unknown request type in log for seq=" + seq);
            errorMessage = "Unknown request type";
        }

        // Mark as executed
        rs.setStatus(RequestStatus.EXECUTED);
        lastExecutedSeq = seq;
        System.out.println("Node " + nodeId + ": Status set to EXECUTED for seq=" + seq);

        // Mark this client request as processed to prevent future duplicate consensus/execution
        String reqKey = req.getClientId() + ":" + req.getTimestamp();
        trackClientRequestUnsafe(reqKey, seq);

        // Backups should keep timer running to detect leader failures
        if (!isLeader()) {
            // Backups always maintain a timer to detect leader failures
            timerManager.startViewTimer(currentView);
        } else if (hasPendingWorkUnsafe()) {
            // Leader only needs timer if there's pending work
            timerManager.startViewTimer(currentView);
        } else {
            timerManager.cancelViewTimer();
        }

        // Trigger periodic checkpointing if enabled
        maybeTriggerCheckpoint(seq);

    }

    // Returns true if there is any request in-flight in the current view.
    // MUST be called with stateLock held.
    private boolean hasPendingWorkUnsafe() {
        if (!pendingClientRequests.isEmpty()) {
            return true;
        }
        for (Map.Entry<ViewSeq, RequestState> e : requestLog.entrySet()) {
            if (e.getKey().view != currentView) continue;
            RequestState s = e.getValue();
            if (s == null) continue;
            // Only consider real, in-flight instances as pending: PRE_PREPARED or PREPARED or COMMITTED (not EXECUTED)
            if (s.getStatus().ordinal() >= RequestStatus.PRE_PREPARED.ordinal() &&
                    s.getStatus().ordinal() < RequestStatus.EXECUTED.ordinal()) {
                return true;
            }
        }
        return false;
    }

    // Safe wrapper when not holding the lock
    private boolean hasPendingWork() {
        stateLock.lock();
        try {
            return hasPendingWorkUnsafe();
        } finally {
            stateLock.unlock();
        }
    }


    //Print Support Methods

    public DBResponse getDB() {
        Map<String, Long> balances = isBenchmarkEnabled ? stateMachine.sbGetAllCombinedBalances()
                                                        : stateMachine.getAllBalances();
        return DBResponse.newBuilder()
                .setNodeId(this.nodeId)
                .putAllBalances(balances)
                .build();
    }

    public LogResponse getLog() {
        stateLock.lock();
        try {
            LogResponse.Builder builder = LogResponse.newBuilder()
                    .setNodeId(this.nodeId);

            java.util.LinkedHashMap<Long, long[]> ranges = computeViewSequenceRanges();
            for (Map.Entry<Long, long[]> range : ranges.entrySet()) {
                long v = range.getKey();
                long min = range.getValue()[0];
                long max = range.getValue()[1];
                for (long seq = min; seq <= max; seq++) {
                    RequestState rs = getState(v, seq);
                    if (rs == null) continue;
                    Long ppv = rs.getPrePrepareView();
                    if (ppv == null || ppv.longValue() != v) continue;
                    String txInfo = "NO-OP";
                    String tsStr = "-";
                    String dig12 = "-";
                    String status = rs.getStatus().getCode();
                    ClientRequest req = rs.getRequest();
                    if (req != null && req != ClientRequest.getDefaultInstance()) {
                        if (req.hasTransfer()) {
                            txInfo = req.getTransfer().getSenderId() + " -> " +
                                    req.getTransfer().getReceiverId() + " (" +
                                    req.getTransfer().getAmount() + ")";
                        } else if (req.hasBalance()) {
                            txInfo = "Balance for " + req.getBalance().getAccountId();
                        }
                        tsStr = String.valueOf(req.getTimestamp());
                        byte[] d = computeDigest(req);
                        String hex = bytesToHex(d);
                        dig12 = hex.length() > 12 ? hex.substring(0, 12) : hex;
                    } else {
                        ByteString dig = rs.getRequestDigest();
                        if (dig != null) {
                            String hex = bytesToHex(dig.toByteArray());
                            dig12 = hex.length() > 12 ? hex.substring(0, 12) : hex;
                        }
                    }

                    LogEntry logEntry = LogEntry.newBuilder()
                            .setSequenceNumber(seq)
                            .setTransactionInfo("ts=" + tsStr + " view=" + v + " dig=" + dig12 + " | " + txInfo)
                            .setStatus(status)
                            .build();
                    builder.addEntries(logEntry);
                }
            }

            return builder.build();
        } finally {
            stateLock.unlock();
        }
    }

    public StatusResponse getStatus(long sequenceNumber) {
        stateLock.lock();
        try {
            RequestState state = getBestForSeqUnsafe(sequenceNumber);
            String status = (state == null)
                    ? ((sequenceNumber <= lastExecutedSeq) ? "E" : "PP")
                    : state.getStatus().getCode();

            return StatusResponse.newBuilder()
                    .setNodeId(this.nodeId)
                    .setSequenceNumber(sequenceNumber)
                    .setStatus(status)
                    .build();
        } finally {
            stateLock.unlock();
        }
    }

    public ViewResponse getView() {
        stateLock.lock();
        try {
            return ViewResponse.newBuilder()
                    .setNodeId(this.nodeId)
                    .addAllNewViewMessages(allNewViewMessages)
                    .build();
        } finally {
            stateLock.unlock();
        }
    }

    public CheckpointResponse getCheckpoint() {
        stateLock.lock();
        try {
            CheckpointResponse.Builder b = CheckpointResponse.newBuilder()
                    .setNodeId(this.nodeId);

            if (lastStableCheckpointSeq > 0 && lastStableCheckpointDigest != null) {
                b.setLastStableSequenceNumber(lastStableCheckpointSeq)
                 .setLastStableDigest(lastStableCheckpointDigest);
            } else {
                b.setLastStableSequenceNumber(0L);
            }

            java.util.List<Long> seqs = new java.util.ArrayList<>(checkpointProofs.keySet());
            java.util.Collections.sort(seqs);
            for (Long s : seqs) {
                if (lastStableCheckpointSeq > 0 && s > lastStableCheckpointSeq) {
                    continue; // only list up to the latest stable checkpoint
                }
                Map<ByteString, Map<Integer, CheckpointMessage>> byDig = checkpointProofs.get(s);
                if (byDig == null || byDig.isEmpty()) continue;
                java.util.List<ByteString> digests = new java.util.ArrayList<>(byDig.keySet());
                digests.sort((a, c) -> bytesToHex(a.toByteArray()).compareTo(bytesToHex(c.toByteArray())));
                for (ByteString d : digests) {
                    Map<Integer, CheckpointMessage> m = byDig.get(d);
                    if (m == null || m.isEmpty()) continue;
                    CheckpointEntry.Builder ce = CheckpointEntry.newBuilder()
                            .setSequenceNumber(s)
                            .setStateDigest(d);
                    java.util.List<Integer> ids = new java.util.ArrayList<>(m.keySet());
                    java.util.Collections.sort(ids);
                    for (Integer id : ids) {
                        ce.addProofs(m.get(id));
                    }
                    b.addEntries(ce.build());
                }
            }

            return b.build();
        } finally {
            stateLock.unlock();
        }
    }

    public boolean isActiveForSet() {
        return activeForSet;
    }

    public void applyLiveNodesConfig(java.util.List<Integer> liveNodeIds) {
        boolean active = (liveNodeIds == null) || liveNodeIds.contains(this.nodeId);
        this.activeForSet = active;
        System.out.println("Node " + nodeId + ": activeForSet=" + active + " (configured via gRPC)");
    }

    public void applyAttackConfig(boolean enabled, java.util.List<Integer> byzantineNodeIds, String attacksSpec) {
        boolean amByzantine = enabled && byzantineNodeIds != null && byzantineNodeIds.contains(this.nodeId);
        attackEnabled = amByzantine;
        attackCrash = false;
        attackSign = false;
        attackTime = false;
        attackEquivocation = false;
        attackOmission = false;
        attackDarkTargets.clear();
        attackEquivTargets.clear();

        if (amByzantine && attacksSpec != null && !attacksSpec.trim().isEmpty()) {
            for (String spec : attacksSpec.split(";")) {
                String tok = spec.trim();
                if (tok.isEmpty()) continue;
                if (tok.equals("sign")) attackSign = true;
                else if (tok.equals("crash")) attackCrash = true;
                else if (tok.equals("time")) attackTime = true;
                else if (tok.startsWith("time(")) {
                    attackTime = true;
                    int a = tok.indexOf('('), b = tok.lastIndexOf(')');
                    if (a != -1 && b != -1 && b > a+1) {
                        String inner = tok.substring(a+1, b).trim();
                        try { attackDelayMs = Long.parseLong(inner); } catch (NumberFormatException ignored) {}
                    }
                }
                else if (tok.equals("omit") || tok.equals("omission") || tok.equals("noresp") || tok.equals("notresponding")) attackOmission = true;
                else if (tok.startsWith("dark(")) {
                    int a = tok.indexOf('('), b = tok.lastIndexOf(')');
                    if (a != -1 && b != -1 && b > a+1) {
                        String inner = tok.substring(a+1, b);
                        for (String part : inner.split(",")) {
                            String t = part.trim();
                            if (t.startsWith("n")) {
                                try { attackDarkTargets.add(Integer.parseInt(t.substring(1))); } catch (NumberFormatException ignored) {}
                            }
                        }
                    }
                } else if (tok.startsWith("equivocation(")) {
                    attackEquivocation = true;
                    int a = tok.indexOf('('), b = tok.lastIndexOf(')');
                    if (a != -1 && b != -1 && b > a+1) {
                        String inner = tok.substring(a+1, b);
                        for (String part : inner.split(",")) {
                            String t = part.trim();
                            if (t.startsWith("n")) {
                                try { attackEquivTargets.add(Integer.parseInt(t.substring(1))); } catch (NumberFormatException ignored) {}
                            }
                        }
                    }
                }
            }
        }
        System.out.println("Node " + nodeId + ": attackEnabled=" + attackEnabled +
                " crash=" + attackCrash + " sign=" + attackSign + " time=" + attackTime +
                " equiv=" + attackEquivocation + " omit=" + attackOmission + " darkTargets=" + attackDarkTargets + " equivTargets=" + attackEquivTargets);
    }

    private boolean shouldDropOutboundTo(int peerId) {
        if (!attackEnabled) return false;
        boolean drop = attackDarkTargets.contains(peerId);
        if (drop) {
            System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] DARK attack: dropping outbound to peer " + peerId);
        }
        return drop;
    }

    private void maybeDelay() {
        if (attackEnabled && attackTime && isLeader()) {  // Added isLeader() check
            long d = Math.max(1L, attackDelayMs);
            System.out.println("Node " + nodeId + " [BYZANTINE BEHAVIOUR] TIME delay attack (leader): sleeping " + d + " ms before send");
            try { Thread.sleep(d); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); }
        }
    }

    public boolean isCrashedForSet() {
        return attackEnabled && attackCrash;
    }

    // --- Print Functions ---

    public void printDB() {
        System.out.println("\n--- Datastore Matrix (Node " + nodeId + ") ---");
        java.util.List<String> accounts = java.util.Arrays.asList("A", "B", "C", "D", "E");
        StringBuilder header = new StringBuilder();
        header.append(String.format("%-8s", ""));
        for (String a : accounts) {
            header.append(String.format("%-10s", a));
        }
        System.out.println(header);

        StringBuilder row = new StringBuilder();
        row.append(String.format("%-8s", ("Node " + nodeId + ":")));
        for (String acc : accounts) {
            long bal = stateMachine.getBalance(acc);
            row.append(String.format("%-10d", bal));
        }
        System.out.println(row);
        System.out.println("--------------------------------------------\n");
    }

    public void printLog() {
        stateLock.lock();
        try {
            System.out.println("\n--- Request Log (Node " + nodeId + ") ---");
            java.util.LinkedHashMap<Long, long[]> ranges = computeViewSequenceRanges();
            if (ranges.isEmpty()) {
                System.out.println("(empty log)");
                System.out.println("--------------------------\n");
                return;
            }
            for (Map.Entry<Long, long[]> entry : ranges.entrySet()) {
                long view = entry.getKey();
                long minSeq = entry.getValue()[0];
                long maxSeq = entry.getValue()[1];
                for (long seq = minSeq; seq <= maxSeq; seq++) {
                    RequestState rs = getState(view, seq);
                    if (rs == null) continue;
                    Long ppv = rs.getPrePrepareView();
                    if (ppv == null || ppv.longValue() != view) continue;
                    ClientRequest req = rs.getRequest();
                    String txInfo = "Unknown/Placeholder Request";
                    String tsStr = "-";
                    String dig10 = "-";
                    String status = rs.getStatus().getCode();
                    if (req != null && req != ClientRequest.getDefaultInstance()) {
                        if (req.hasTransfer()) {
                            txInfo = req.getTransfer().getSenderId() + " -> " + req.getTransfer().getReceiverId() +
                                    " (" + req.getTransfer().getAmount() + ")";
                        } else if (req.hasBalance()) {
                            txInfo = "Balance Req for " + req.getBalance().getAccountId();
                        }
                        tsStr = String.valueOf(req.getTimestamp());
                        byte[] d = computeDigest(req);
                        String hex = bytesToHex(d);
                        dig10 = hex.length() > 10 ? hex.substring(0, 10) : hex;
                    } else if (rs.getRequestDigest() != null) {
                        String hex = bytesToHex(rs.getRequestDigest().toByteArray());
                        dig10 = hex.length() > 10 ? hex.substring(0, 10) : hex;
                    }
                    System.out.println("Seq " + seq + " [view=" + view + "]: ts=" + tsStr +
                            " digest=" + dig10 + " | [ " + txInfo + " ] | Status: " + status);
                }
            }
            System.out.println("--------------------------\n");
        } finally {
            stateLock.unlock();
        }
    }

    public void printStatus(long sequenceNumber) {
        stateLock.lock();
        try {
            RequestState state = getBestForSeqUnsafe(sequenceNumber);
            String status = (state == null)
                    ? ((sequenceNumber <= lastExecutedSeq) ? "E" : "PP")
                    : state.getStatus().getCode();
            System.out.println("Status for Seq " + sequenceNumber + " on Node " + nodeId + ": " + status);
        } finally {
            stateLock.unlock();
        }
    }

    private java.util.LinkedHashMap<Long, long[]> computeViewSequenceRanges() {
        java.util.LinkedHashMap<Long, long[]> ranges = new java.util.LinkedHashMap<>();
        java.util.Map<Long, Long> observedMin = new java.util.HashMap<>();
        java.util.Map<Long, Long> observedMax = new java.util.HashMap<>();
        for (Map.Entry<ViewSeq, RequestState> entry : requestLog.entrySet()) {
            long view = entry.getKey().view;
            long seq = entry.getKey().seq;
            observedMin.merge(view, seq, (a, b) -> Math.min(a, b));
            observedMax.merge(view, seq, (a, b) -> Math.max(a, b));
        }

        java.util.Set<Long> views = new java.util.HashSet<>();
        views.addAll(observedMin.keySet());
        views.addAll(observedMax.keySet());
        views.addAll(viewMinSeq.keySet());
        views.addAll(viewMaxSeq.keySet());
        views.add(currentView);
        views.add(1L);
        if (views.isEmpty()) {
            views.add(1L);
        }
        java.util.List<Long> sortedViews = new java.util.ArrayList<>(views);
        sortedViews.sort(Long::compare);
        long minView = sortedViews.get(0);
        if (minView > 1L) minView = 1L;
        long maxView = sortedViews.get(sortedViews.size() - 1);
        if (maxView < currentView) {
            maxView = currentView;
        }

        for (long view = minView; view <= maxView; view++) {
            long minSeq = viewMinSeq.getOrDefault(view, 1L);
            Long obsMin = observedMin.get(view);
            if (obsMin != null) {
                if (minSeq <= 0L) {
                    minSeq = obsMin;
                } else {
                    minSeq = Math.min(minSeq, obsMin);
                }
            }
            long maxSeq = viewMaxSeq.getOrDefault(view, 0L);
            Long obsMax = observedMax.get(view);
            if (obsMax != null) {
                maxSeq = Math.max(maxSeq, obsMax);
            }
            if (maxSeq == 0L && obsMin != null) {
                maxSeq = Math.max(obsMin, minSeq);
            }
            if (maxSeq == 0L) {
                continue;
            }
            if (minSeq <= 0L) minSeq = 1L;
            if (maxSeq < minSeq) {
                maxSeq = minSeq;
            }
            ranges.put(view, new long[]{minSeq, maxSeq});
        }
        return ranges;
    }

    public void printView() {
        stateLock.lock();
        try {
            System.out.println("\n--- New-View Messages (Node " + nodeId + ") ---");
            System.out.println("Checkpointing enabled: " + checkpointEnabled);
            if (checkpointEnabled) {
                if (lastStableCheckpointSeq > 0 && lastStableCheckpointDigest != null) {
                    String dhex = bytesToHex(lastStableCheckpointDigest.toByteArray());
                    String d12 = dhex.length() > 12 ? dhex.substring(0, 12) : dhex;
                    Map<ByteString, Map<Integer, CheckpointMessage>> byDig = checkpointProofs.get(lastStableCheckpointSeq);
                    Map<Integer, CheckpointMessage> proofs = (byDig != null) ? byDig.get(lastStableCheckpointDigest) : null;
                    int pcount = (proofs != null) ? proofs.size() : 0;
                    System.out.println("Last stable checkpoint: seq=" + lastStableCheckpointSeq + ", proofs=" + pcount + ", digest=" + d12);
                } else {
                    System.out.println("Last stable checkpoint: (none)");
                }

                if (checkpointProofs.isEmpty()) {
                    System.out.println("Checkpoint proofs collected: (none)");
                } else {
                    System.out.println("Checkpoint proofs collected:");
                    java.util.List<Long> seqs = new java.util.ArrayList<>(checkpointProofs.keySet());
                    java.util.Collections.sort(seqs);
                    for (Long s : seqs) {
                        Map<ByteString, Map<Integer, CheckpointMessage>> byDig = checkpointProofs.get(s);
                        if (byDig == null || byDig.isEmpty()) continue;
                        java.util.List<ByteString> digests = new java.util.ArrayList<>(byDig.keySet());
                        digests.sort((a, b) -> bytesToHex(a.toByteArray()).compareTo(bytesToHex(b.toByteArray())));
                        for (ByteString d : digests) {
                            Map<Integer, CheckpointMessage> m = byDig.get(d);
                            int c = (m != null) ? m.size() : 0;
                            String dhex = bytesToHex(d.toByteArray());
                            String d10 = dhex.length() > 10 ? dhex.substring(0, 10) : dhex;
                            boolean stable = c >= (2 * f + 1);
                            System.out.println("  - seq=" + s + ", digest=" + d10 + ", proofs=" + c + (stable ? " [STABLE]" : ""));
                        }
                    }
                }
            }
            if (allNewViewMessages.isEmpty()) {
                System.out.println("(No view changes occurred)");
            } else {
                for (NewViewMessage nv : allNewViewMessages) {
                    System.out.println("View " + nv.getNewView() + ":");
                    System.out.println("  View-Change messages (" + nv.getViewChangeMessagesCount() + "):");
                    for (ViewChangeMessage vc : nv.getViewChangeMessagesList()) {
                        System.out.println("    - From replica " + vc.getReplicaId() + ", new_view=" + vc.getNewView() + ", prepared_proofs=" + vc.getPreparedProofsCount());
                        if (vc.hasStableCheckpoint()) {
                            CheckpointCertificate c = vc.getStableCheckpoint();
                            String dhex = bytesToHex(c.getStateDigest().toByteArray());
                            String d10 = dhex.length() > 10 ? dhex.substring(0, 10) : dhex;
                            System.out.println("      stable_ckpt: seq=" + c.getSequenceNumber() + ", proofs=" + c.getProofsCount() + ", digest=" + d10);
                        }
                        for (CollectedPreparations p : vc.getPreparedProofsList()) {
                            String dhex = bytesToHex(p.getRequestDigest().toByteArray());
                            String d10 = dhex.length() > 10 ? dhex.substring(0, 10) : dhex;
                            System.out.println("        proof: seq=" + p.getSequenceNumber() + ", view=" + p.getView() + ", digest=" + d10 + ", prepares=" + p.getPrepareMessagesCount());
                        }
                    }
                    System.out.println("  Re-proposed PrePrepare messages (" + nv.getPrePrepareMessagesCount() + "):");
                    for (PrePrepareMessage ppm : nv.getPrePrepareMessagesList()) {
                        String dhex = bytesToHex(ppm.getRequestDigest().toByteArray());
                        String d10 = dhex.length() > 10 ? dhex.substring(0, 10) : dhex;
                        System.out.println("    - seq=" + ppm.getSequenceNumber() + ", view=" + ppm.getView() + ", leader=" + ppm.getReplicaId() + ", digest=" + d10);
                    }
                }
            }
            System.out.println("--------------------------------\n");
        } finally {
            stateLock.unlock();
        }
    }


    // Random helper functions

    private static String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder(2 * bytes.length);
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }
}
