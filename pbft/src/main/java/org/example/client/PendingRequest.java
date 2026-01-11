package org.example.client;

import org.example.pbft.grpc.ClientReply;
import org.example.security.SignatureUtil;

import java.security.PublicKey;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Tracks replies for a single pending client request.
 * Collects f+1 matching replies from different nodes.
 */
public class PendingRequest {
    private final String clientId;
    private final long timestamp;
    private final int f;
    private final CountDownLatch latch;
    // Timer for this request
    private ClientTimer timer;

    // Tracks replies grouped by result: resultKey -> (nodeId -> reply)
    private final Map<String, Map<Integer, ClientReply>> repliesByResult;

    // Tracks which nodes have sent replies (for deduplication)
    private final Set<Integer> receivedFromNodes;

    private volatile ClientReply finalReply;
    private volatile boolean alreadyCompleted = false;

    public PendingRequest(String clientId, long timestamp, int f) {
        this.clientId = clientId;
        this.timestamp = timestamp;
        this.f = f;
        this.latch = new CountDownLatch(1);
        this.repliesByResult = new ConcurrentHashMap<>();
        this.receivedFromNodes = ConcurrentHashMap.newKeySet();
    }

    /**
     * Adds a reply from a node. Returns true if quorum reached.
     */
    public synchronized boolean addReply(ClientReply reply, PublicKey nodeKey, int nodeId) {
        // Early exit if already completed
        if (alreadyCompleted) {
//            System.out.println("[PendingRequest] Already completed for " + clientId + ":" +
//                    timestamp + ". Ignoring late reply from node " + nodeId);
            return false;
        }

        // Deduplication check - if already received from this node
        if (receivedFromNodes.contains(nodeId)) {
//            System.out.println("[Dedup] Already received reply from node " + nodeId +
//                    " for " + clientId + ":" + timestamp + ". Ignoring duplicate.");
            return false;
        }

        // Verify signature
        String dataToVerify = reply.getClientId() + ":" + reply.getTimestamp() + ":" +
                reply.getView() + ":" + reply.getSuccess() + ":" + nodeId;
        byte[] signature = reply.getSignature().toByteArray();

        if (!SignatureUtil.verify(nodeKey, dataToVerify.getBytes(), signature)) {
//            System.err.println("[Security] Invalid signature from node " + nodeId +
//                    " for " + clientId + ":" + timestamp);
            return false;
        }

        // Validate reply matches this request
        if (!reply.getClientId().equals(clientId) || reply.getTimestamp() != timestamp) {
//            System.err.println("[Error] Reply mismatch! Expected " + clientId + ":" + timestamp +
//                    " but got " + reply.getClientId() + ":" + reply.getTimestamp());
            return false;
        }

//        System.out.println("[ClientManager] Verified reply from node " + nodeId +
//                " for " + clientId + ":" + timestamp);

        // Mark as received
        receivedFromNodes.add(nodeId);

        // Create result key for grouping
        String resultKey;
        if (reply.hasBalanceAmount()) {
            resultKey = "balance:" + reply.getBalanceAmount();
        } else {
            resultKey = "success:" + reply.getSuccess();
        }

        // Add to result group (naturally deduplicates by nodeId)
        repliesByResult.putIfAbsent(resultKey, new ConcurrentHashMap<>());
        Map<Integer, ClientReply> replicasForResult = repliesByResult.get(resultKey);
        replicasForResult.put(nodeId, reply);

//        System.out.println("[PendingRequest] " + clientId + ":" + timestamp +
//                " - Received " + replicasForResult.size() + " matching '" +
//                resultKey + "' replies (need " + (f + 1) + ")");

        // Check if quorum reached
        if (replicasForResult.size() >= f + 1 && !alreadyCompleted) {
            alreadyCompleted = true;
            finalReply = reply;

            // Cancel timer on successful completion
            if (timer != null && !timer.isCancelled()) {
                //System.out.println("[PendingRequest] Cancelling timer for " + clientId + ":" + timestamp);
                timer.cancel();
            }

            latch.countDown();
//            System.out.println("[SUCCESS] " + clientId + ":" + timestamp +
//                    " - Achieved quorum with " + replicasForResult.size() + " replies");
            return true;
        }

        return false;
    }

    /**
     * Blocks until f+1 matching replies received or timeout.
     */
    public ClientReply waitForResult(long timeoutMs) throws InterruptedException {
        boolean completed = latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        if (!completed) {
//            System.err.println("[Timeout] " + clientId + ":" + timestamp +
//                    " - Only received replies from " + receivedFromNodes.size() +
//                    " nodes (need " + (f + 1) + ")");
        }
        return completed ? finalReply : null;
    }

    /**
     * Associates a timer with this pending request.
     */
    public void setTimer(ClientTimer timer) {
        this.timer = timer;
    }

    /**
     * Gets the timer associated with this request.
     */
    public ClientTimer getTimer() {
        return timer;
    }
}