package org.example.client;

import com.google.protobuf.ByteString;
import io.grpc.StatusRuntimeException;
import org.example.pbft.grpc.*;
import org.example.security.SignatureUtil;

import java.io.File;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Represents a single client (e.g., 'A', 'B', 'C').
 * This class holds the client's state, such as its ID, keys, and leader hint.
 * It is responsible for sending its own requests as a "closed-loop" client.
 */
public class Client {

    private final String clientId;

    private final PrivateKey privateKey;
    private final ClientManager manager;
    private volatile int leaderHint;
    private final AtomicLong logicalClock;
    private static final String CLIENT_PRIVATE_KEY_DIR = "keys" + File.separator + "client" + File.separator + "private";

    // Client timer configuration
    private static final long CLIENT_TIMEOUT_MS = 5000;
    private static final int MAX_RETRIES = 5;

    public Client(String clientId, ClientManager manager) {
        this.clientId = clientId;
        this.manager = manager;
        this.leaderHint = 1;
        this.logicalClock = new AtomicLong(0);

        try {
            String privateKeyPath = CLIENT_PRIVATE_KEY_DIR + File.separator + this.clientId + ".key";
            this.privateKey = SignatureUtil.loadPrivateKey(privateKeyPath);
            //System.out.println("Client " + clientId + " loaded its private key from: " + privateKeyPath);
        } catch (Exception e) {
            //System.err.println("FATAL: Client " + clientId + " could not load its private key.");
            throw new RuntimeException(e);
        }
    }

    public void sendSmallBankBalanceRequest() {
        long timestamp = this.logicalClock.incrementAndGet();

        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbBalance(org.example.pbft.grpc.SmallBankBalance.newBuilder()
                        .setAccountId(this.clientId)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        String dataToSign = clientId + ":" + timestamp;
        byte[] signature = SignatureUtil.sign(this.privateKey, dataToSign.getBytes());
        b.setSignature(ByteString.copyFrom(signature));
        ClientRequest request = b.build();

        // Reuse existing read-only flow but for sb_balance
        final boolean[] timedOut = {false};
        ClientTimer timer = new ClientTimer(clientId, timestamp, CLIENT_TIMEOUT_MS, () -> {
            timedOut[0] = true;
        });
        timer.start();

        BalanceReplyCollector collector = new BalanceReplyCollector(manager.getF());
        for (Map.Entry<Integer, ClientServiceGrpc.ClientServiceBlockingStub> entry : manager.getStubs().entrySet()) {
            if (timedOut[0]) break;
            int nodeId = entry.getKey();
            ClientServiceGrpc.ClientServiceBlockingStub stub = entry.getValue();
            try {
                ClientReply reply = stub.getBalance(request);
                PublicKey nodeKey = manager.getNodePublicKey(nodeId);
                if (nodeKey == null) continue;
                String dataToVerify = reply.getView() + ":" + reply.getBalanceAmount();
                byte[] sig = reply.getSignature().toByteArray();
                if (sig != null && sig.length > 0 && SignatureUtil.verify(nodeKey, dataToVerify.getBytes(), sig)) {
                    collector.addReply(reply.getBalanceAmount(), nodeId);
                }
            } catch (Exception ignored) {}
        }
        timer.cancel();
    }

    public void sendSmallBankWriteRequest(ClientRequest request) {
        long timestamp = request.getTimestamp();
        for (int attempt = 1; attempt <= MAX_RETRIES; attempt++) {
            manager.registerPendingRequest(this.clientId, timestamp);
            final int currentAttempt = attempt;
            ClientTimer timer = new ClientTimer(clientId, timestamp, CLIENT_TIMEOUT_MS, () -> {
                multicastTransferRequest(request);
            });
            PendingRequest pending = manager.getPendingRequest(clientId, timestamp);
            if (pending != null) { pending.setTimer(timer); timer.start(); }
            if (attempt == 1) {
                sendWriteRequest(request);
            } else {
                multicastTransferRequest(request);
            }
            ClientReply finalReply = manager.waitForReply(this.clientId, timestamp, CLIENT_TIMEOUT_MS);
            if (finalReply != null) {
                return;
            }
            if (attempt < MAX_RETRIES) {
                try { Thread.sleep(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            } else {
                manager.removePendingRequest(this.clientId, timestamp);
            }
        }
    }

    // Builders for SmallBank write ops
    public ClientRequest buildSbDepositChecking(String accountId, long amount) {
        long timestamp = this.logicalClock.incrementAndGet();
        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbDepositChecking(org.example.pbft.grpc.SmallBankDepositChecking.newBuilder()
                        .setAccountId(accountId)
                        .setAmount(amount)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        byte[] sig = SignatureUtil.sign(this.privateKey, (clientId + ":" + timestamp).getBytes());
        b.setSignature(ByteString.copyFrom(sig));
        return b.build();
    }

    public ClientRequest buildSbTransactSavings(String accountId, long amount) {
        long timestamp = this.logicalClock.incrementAndGet();
        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbTransactSavings(org.example.pbft.grpc.SmallBankTransactSavings.newBuilder()
                        .setAccountId(accountId)
                        .setAmount(amount)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        byte[] sig = SignatureUtil.sign(this.privateKey, (clientId + ":" + timestamp).getBytes());
        b.setSignature(ByteString.copyFrom(sig));
        return b.build();
    }

    public ClientRequest buildSbWriteCheck(String accountId, long amount) {
        long timestamp = this.logicalClock.incrementAndGet();
        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbWriteCheck(org.example.pbft.grpc.SmallBankWriteCheck.newBuilder()
                        .setAccountId(accountId)
                        .setAmount(amount)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        byte[] sig = SignatureUtil.sign(this.privateKey, (clientId + ":" + timestamp).getBytes());
        b.setSignature(ByteString.copyFrom(sig));
        return b.build();
    }

    public ClientRequest buildSbSendPayment(String fromId, String toId, long amount) {
        long timestamp = this.logicalClock.incrementAndGet();
        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbSendPayment(org.example.pbft.grpc.SmallBankSendPayment.newBuilder()
                        .setFromId(fromId)
                        .setToId(toId)
                        .setAmount(amount)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        byte[] sig = SignatureUtil.sign(this.privateKey, (clientId + ":" + timestamp).getBytes());
        b.setSignature(ByteString.copyFrom(sig));
        return b.build();
    }

    public ClientRequest buildSbAmalgamate(String fromId, String toId) {
        long timestamp = this.logicalClock.incrementAndGet();
        ClientRequest.Builder b = ClientRequest.newBuilder()
                .setSbAmalgamate(org.example.pbft.grpc.SmallBankAmalgamate.newBuilder()
                        .setFromId(fromId)
                        .setToId(toId)
                        .build())
                .setClientId(this.clientId)
                .setTimestamp(timestamp);
        byte[] sig = SignatureUtil.sign(this.privateKey, (clientId + ":" + timestamp).getBytes());
        b.setSignature(ByteString.copyFrom(sig));
        return b.build();
    }


    public void resetTimestamp() {
        this.logicalClock.set(0);
    }

    /**
     * Sends a read-write transfer request with timer and retry logic.
     * Clients should be able to resend the requests to the system (all nodes)
     * if they have not received the reply on time (i.e., when the client timer expires)."
     */
    public void sendTransferRequest(String receiverId, long amount) {
        ClientRequest request = buildRequest(receiverId, amount, false);
        long timestamp = request.getTimestamp();

        // Retry loop
        for (int attempt = 1; attempt <= MAX_RETRIES; attempt++) {
            //System.out.println("[" + clientId + "] Transfer attempt " + attempt + "/" + MAX_RETRIES + " for request " + clientId + ":" + timestamp);

            // Register pending request BEFORE creating timer
            manager.registerPendingRequest(this.clientId, timestamp);

            // Create timer with timeout callback
            final int currentAttempt = attempt;
            ClientTimer timer = new ClientTimer(clientId, timestamp, CLIENT_TIMEOUT_MS, () -> {
                //System.err.println("[" + clientId + "] Transfer request TIMED OUT on attempt " + currentAttempt + "/" + MAX_RETRIES);
                // Immediately broadcast to all active nodes (including the leader) upon timeout
                //System.out.println("[" + clientId + "] Multicasting transfer due to client timeout (attempt " + currentAttempt + ")");
                multicastTransferRequest(request);
            });

            // Associate timer with pending request
            PendingRequest pending = manager.getPendingRequest(clientId, timestamp);
            if (pending != null) {
                pending.setTimer(timer);
                timer.start();
            }

            // Send request - first to leader, then multicast on retry
            if (attempt == 1) {
                sendWriteRequest(request);
            } else {
                //System.out.println("[" + clientId + "] Multicasting to all nodes (retry)");
                multicastTransferRequest(request);
            }

            // BLOCK and wait for f+1 matching replies
            ClientReply finalReply = manager.waitForReply(this.clientId, timestamp, CLIENT_TIMEOUT_MS);

            // Check result
            if (finalReply != null && finalReply.getSuccess()) {
                //System.out.println("\n[" + clientId + "] Transfer SUCCESSFUL");
                //System.out.println("[" + clientId + "] Confirmed by " + (manager.getF() + 1) + " nodes\n");
                return; // Success - exit retry loop
            } else if (finalReply != null && !finalReply.getSuccess()) {
                //System.err.println("\n[" + clientId + "] Transfer FAILED: " + finalReply.getErrorMessage());
                //System.err.println("[" + clientId + "] Reason: Insufficient balance (no retry needed)\n");
                return; // Failed due to insufficient balance - don't retry per PDF
            }

            // Timeout occurred - decide whether to retry
            if (attempt < MAX_RETRIES) {
                //System.err.println("[" + clientId + "] Transfer TIMEOUT - Will retry...");
                //System.err.println("[" + clientId + "] Attempt " + attempt + "/" + MAX_RETRIES + " failed\n");

                // Small delay before retry
                try {
                    Thread.sleep(100);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else {
                //System.err.println("\n[" + clientId + "] Transfer FAILED after " + MAX_RETRIES + " attempts");
                //System.err.println("[" + clientId + "] Could not receive f+1 matching replies\n");
                // Final failure: remove pending to avoid leaking the entry
                manager.removePendingRequest(this.clientId, timestamp);
            }
        }
    }

    /**
     * Sends a write-request (transfer or consensus-balance) to the leader.
     */
    private void sendWriteRequest(ClientRequest request) {
        // Try sending to the leader hint
        try {
            //System.out.println("[DEBUG][Client " + clientId + "] Attempting submitTransfer RPC to Leader Hint: " + leaderHint + " (Port " + (manager.getBasePort() + leaderHint) + ")");
            ClientServiceGrpc.ClientServiceBlockingStub leaderStub = manager.getStub(leaderHint);
            if (leaderStub == null) {
                //System.err.println("[" + clientId + "] No stub for leader " + leaderHint + " (likely disabled). Multicasting...");
                multicastTransferRequest(request);
                return;
            }
            ClientReply ack = leaderStub.submitTransfer(request);
            if (ack != null) {
                long newView = ack.getView();
                this.leaderHint = (int) ((newView - 1) % manager.getN()) + 1;
                //System.out.println("[" + clientId + "] Request ACK received from leader " + leaderHint);
            } else {
                //System.err.println("[" + clientId + "] Received null ACK from leader. Multicasting...");
                multicastTransferRequest(request);
            }
        } catch (StatusRuntimeException e) {
            //System.err.println("[" + clientId + "] Leader " + leaderHint + " is down or not the leader. Multicasting...");
            multicastTransferRequest(request); // If leader fails, multicast
        } catch (Exception e) {
            //System.err.println("[" + clientId + "] Error contacting leader " + leaderHint + ": " + e.getMessage() + ". Multicasting...");
            multicastTransferRequest(request);
        }
    }


    /**
     * Helper to multicast a transfer request to ALL nodes if the leader is down.
     */
    private void multicastTransferRequest(ClientRequest request) {
        for (ClientServiceGrpc.ClientServiceBlockingStub stub : manager.getAllStubs()) {
            try {
                stub.submitTransfer(request);
            } catch (StatusRuntimeException e) {}
        }
    }

    public void sendBalanceRequest() {
        ClientRequest request = buildRequest(null, 0, true);
        long timestamp = request.getTimestamp();

        // Create timer for balance request
        final boolean[] timedOut = {false};
        ClientTimer timer = new ClientTimer(clientId, timestamp, CLIENT_TIMEOUT_MS, () -> {
            timedOut[0] = true;
            //System.err.println("[" + clientId + "] Balance request TIMED OUT");
        });

        timer.start();

        // Create collector for tracking replies
        BalanceReplyCollector collector = new BalanceReplyCollector(manager.getF());
        long startTime = System.currentTimeMillis();

        // Multicast to all nodes
        //System.out.println("[" + clientId + "] Multicasting balance request to all " + manager.getN() + " nodes");

        for (Map.Entry<Integer, ClientServiceGrpc.ClientServiceBlockingStub> entry : manager.getStubs().entrySet()) {
            // Check if timer expired during collection
            if (timedOut[0]) {
                //System.err.println("[" + clientId + "] Timer expired during reply collection");
                break;
            }

            int nodeId = entry.getKey();
            ClientServiceGrpc.ClientServiceBlockingStub stub = entry.getValue();

            try {
                //System.out.println("[DEBUG][Client " + clientId + "] Attempting getBalance RPC to Node " + nodeId + " (Port " + (manager.getBasePort() + nodeId) + ")");

                ClientReply reply = stub.getBalance(request);

                // Verify signature
                PublicKey nodeKey = manager.getNodePublicKey(nodeId);
                if (nodeKey == null) {
                    //System.err.println("[" + clientId + "] Cannot verify reply from node " + nodeId + ". Public key not loaded.");
                    continue;
                }

                String dataToVerify = reply.getView() + ":" + reply.getBalanceAmount();
                byte[] signature = reply.getSignature().toByteArray();

                if (signature == null || signature.length == 0) {
                    //System.err.println("[" + clientId + "] Discarding balance reply from node " + nodeId + ". Reply was not signed.");
                    continue;
                }

                //System.out.println("[CRYPTO][Client " + clientId + "] Verifying balance reply from node " + nodeId);

                if (SignatureUtil.verify(nodeKey, dataToVerify.getBytes(), signature)) {
                    //System.out.println("[CRYPTO][Client " + clientId + "] Signature VERIFIED from node " + nodeId);

                    long balance = reply.getBalanceAmount();

                    // Add to collector and check if we have quorum
                    if (collector.addReply(balance, nodeId)) {
                        // We have 2f+1 matching replies!
                        timer.cancel();

                        System.out.println("\n[" + clientId + "] SUCCESS BALANCE: " + balance);
                        System.out.println("[" + clientId + "] Confirmed by " + (2 * manager.getF() + 1) + " nodes\n");
                        return;  // Exit immediately
                    }
                } else {
                    //System.err.println("[" + clientId + "] INVALID SIGNATURE from node " + nodeId);
                }

            } catch (StatusRuntimeException e) {
//                System.err.println("[" + clientId + "] Node " + nodeId +
//                        " did not respond: " + e.getStatus());
            }
        }

       // Finished collecting replies
        long elapsed = System.currentTimeMillis() - startTime;
        timer.cancel();

        Map<Long, Set<Integer>> results = collector.getResults();
        int totalReplies = collector.getTotalReplies();

        //System.out.println("[" + clientId + "] Collected " + totalReplies + " replies in " + elapsed + "ms");

        // We need 2f+1 matching replies
        int requiredReplies = 2 * manager.getF() + 1;

        if (totalReplies < requiredReplies) {
//            System.err.println("[" + clientId + "] INSUFFICIENT REPLIES: Only received " +
//                    totalReplies + "/" + requiredReplies + " replies");

            // Retry as write request via leader
            retryBalanceAsWriteRequest(request, timestamp);
            return;
        }

        // Check if we have quorum for any balance value
        Long quorumBalance = collector.getQuorumBalance();

        if (quorumBalance != null) {
            //System.out.println("\n[" + clientId + "] SUCCESS BALANCE: " + quorumBalance);
            //System.out.println("[" + clientId + "] Confirmed by nodes: " + results.get(quorumBalance) + "\n");
        } else {
//            System.err.println("[" + clientId + "] NO QUORUM: No matching set of " + requiredReplies + " replies");
//            System.err.println("[" + clientId + "] Reply distribution:");

//            for (Map.Entry<Long, Set<Integer>> entry : results.entrySet()) {
//                System.err.println("  Balance " + entry.getKey() + ": " +
//                        entry.getValue().size() + " nodes " + entry.getValue());
//            }

            //System.err.println("[" + clientId + "] Retransmitting as read-write request");

            // Retry as write request
            retryBalanceAsWriteRequest(request, timestamp);
        }
    }

    /**
     * Helper method to retry balance request as a write request via consensus.
     */
    private void retryBalanceAsWriteRequest(ClientRequest request, long timestamp) {
        //System.out.println("[" + clientId + "] Retrying balance as READ-WRITE via consensus protocol");

        // Register pending request
        manager.registerPendingRequest(this.clientId, timestamp);

        // Create timer
        ClientTimer retryTimer = new ClientTimer(clientId, timestamp, CLIENT_TIMEOUT_MS, () -> {
            //System.err.println("[" + clientId + "] Balance retry (via consensus) TIMED OUT");
            // Immediately broadcast to all active nodes (including the leader) upon timeout
            //System.out.println("[" + clientId + "] Multicasting balance-as-write due to client timeout");
            multicastTransferRequest(request);
        });

        PendingRequest pending = manager.getPendingRequest(clientId, timestamp);
        if (pending != null) {
            pending.setTimer(retryTimer);
            retryTimer.start();
        }

        // Send via consensus protocol
        sendWriteRequest(request);

        // Wait for result
        ClientReply finalReply = manager.waitForReply(this.clientId, timestamp, CLIENT_TIMEOUT_MS);

        if (finalReply != null && finalReply.hasBalanceAmount()) {
            System.out.println("\n[" + clientId + "] SUCCESS BALANCE (via consensus): " +
                    finalReply.getBalanceAmount());
            //System.out.println("[" + clientId + "] Confirmed by " + (manager.getF() + 1) + " nodes\n");
        }

        // Clean up pending entry (either success already removed in manager, or final failure here)
        manager.removePendingRequest(this.clientId, timestamp);
    }


    /**
     * Helper to construct and sign a ClientRequest.
     * @param isBalanceRequest true if this is for a balance, false for a transfer
     */
    private ClientRequest buildRequest(String receiverId, long amount, boolean isBalanceRequest) {
        long timestamp = this.logicalClock.incrementAndGet();

        ClientRequest.Builder builder = ClientRequest.newBuilder();

        if (isBalanceRequest) {
            builder.setBalance(BalanceRequest.newBuilder()
                    .setAccountId(this.clientId)
                    .build());
        } else { // It's a transfer
            builder.setTransfer(TransferRequest.newBuilder()
                    .setSenderId(this.clientId)
                    .setReceiverId(receiverId)
                    .setAmount(amount)
                    .build());
        }

        builder.setClientId(this.clientId);
        builder.setTimestamp(timestamp);

        // We create a digest of the core request fields to sign
        String dataToSign = clientId + ":" + timestamp;

        byte[] signature = SignatureUtil.sign(this.privateKey, dataToSign.getBytes());
        builder.setSignature(ByteString.copyFrom(signature));

        return builder.build();
    }



    //Balance Request Class
    private class BalanceReplyCollector {
        private final Map<Long, Set<Integer>> balanceToNodes = new ConcurrentHashMap<>();
        private final AtomicInteger totalReplies = new AtomicInteger(0);
        private final int requiredReplies;

        public BalanceReplyCollector(int f) {
            this.requiredReplies = 2 * f + 1;
        }

        public synchronized boolean addReply(long balance, int nodeId) {
            Set<Integer> nodes = balanceToNodes.computeIfAbsent(balance,
                    k -> ConcurrentHashMap.newKeySet());

            if (nodes.add(nodeId)) {  // Returns false if nodeId already existed
                totalReplies.incrementAndGet();

//                System.out.println("[" + clientId + "] Node " + nodeId +
//                        " reports balance: " + balance +
//                        " (Total agreeing: " + nodes.size() + ")");

                if (nodes.size() >= requiredReplies) {
//                    System.out.println("[" + clientId + "] QUORUM REACHED! " +
//                            nodes.size() + " nodes agree on balance: " + balance);
                    return true;  // Quorum reached!
                }
            }
            return false;
        }

        public Map<Long, Set<Integer>> getResults() {
            return new HashMap<>(balanceToNodes);
        }

        public Long getQuorumBalance() {
            for (Map.Entry<Long, Set<Integer>> entry : balanceToNodes.entrySet()) {
                if (entry.getValue().size() >= requiredReplies) {
                    return entry.getKey();
                }
            }
            return null;
        }

        public int getTotalReplies() {
            return totalReplies.get();
        }
    }
}

