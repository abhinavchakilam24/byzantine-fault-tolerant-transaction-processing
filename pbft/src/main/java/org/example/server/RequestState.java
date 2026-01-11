package org.example.server;

import org.example.pbft.grpc.ClientRequest;
import org.example.pbft.grpc.PrepareMessage;
import org.example.pbft.grpc.CommitMessage;
import com.google.protobuf.ByteString;

import java.util.Set;
import java.util.Map;
import java.util.Collection;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A helper class to track the state of a single client request as it progresses
 * through the PBFT consensus protocol. It holds the original request, its current
 * status, and the sets of prepare and commit votes received from other nodes.
 */
public class RequestState {
    private volatile ClientRequest request;
    private volatile RequestStatus status;
    private volatile ByteString requestDigest;
    private final Set<Integer> prepareVotes;
    private final Set<Integer> commitVotes;
    private final Map<Integer, PrepareMessage> prepareMessages;
    private final Map<Integer, CommitMessage> commitMessages;

    private Integer prePrepareLeaderId = null;
    private Long prePrepareView = null;
    private volatile Long preparedCertificateView = null;
    private volatile Long commitCertificateView = null;

    public RequestState(ClientRequest request, RequestStatus initialStatus) {
        this.request = request;
        this.status = initialStatus;
        this.prepareVotes = ConcurrentHashMap.newKeySet();
        this.commitVotes = ConcurrentHashMap.newKeySet();
        this.prepareMessages = new ConcurrentHashMap<>();
        this.commitMessages = new ConcurrentHashMap<>();
    }

    public void setPrePrepareInfo(int leaderId, long view) {
        this.prePrepareLeaderId = leaderId;
        this.prePrepareView = view;
    }

    public Integer getPrePrepareLeaderId() {
        return prePrepareLeaderId;
    }

    public Long getPrePrepareView() {
        return prePrepareView;
    }

    public Long getPreparedCertificateView() {
        return preparedCertificateView;
    }

    public synchronized void markPreparedInView(long view) {
        this.preparedCertificateView = view;
    }

    public Long getCommitCertificateView() {
        return commitCertificateView;
    }

    public synchronized void markCommittedInView(long view) {
        this.commitCertificateView = view;
    }

    public ClientRequest getRequest() {
        return request;
    }

    public synchronized void fillRequestIfMissing(ClientRequest req) {
        if (this.request == null || this.request == ClientRequest.getDefaultInstance()) {
            this.request = req;
        }
    }

    public ByteString getRequestDigest() {
        return requestDigest;
    }

    public synchronized void setRequestDigestIfMissing(ByteString digest) {
        if (this.requestDigest == null) {
            this.requestDigest = digest;
        }
    }

    public RequestStatus getStatus() {
        return status;
    }

    public void setStatus(RequestStatus status) {
        this.status = status;
    }


    public synchronized boolean addPrepareVote(PrepareMessage msg, int f) {
        int replicaId = msg.getReplicaId();

        // Check for duplicate votes
        if (prepareVotes.contains(replicaId)) {
            System.err.println("Duplicate prepare vote from replica " + replicaId +
                    " for seq=" + msg.getSequenceNumber());
            return prepareVotes.size() >= (2 * f + 1); // Return current quorum status
        }

        // Add the vote and message
        prepareVotes.add(replicaId);
        prepareMessages.put(replicaId, msg);

        // Check if quorum reached
        int threshold = 2 * f + 1;
        boolean quorumReached = prepareVotes.size() >= threshold;

        if (quorumReached && prepareVotes.size() == threshold) {
            System.out.println("Prepare quorum reached for seq=" + msg.getSequenceNumber() +
                    " with " + prepareVotes.size() + " votes");
        }

        return quorumReached;
    }

    public synchronized boolean addCommitVote(CommitMessage msg, int f) {
        int replicaId = msg.getReplicaId();

        // Check for duplicate votes
        if (commitVotes.contains(replicaId)) {
            System.err.println("Duplicate commit vote from replica " + replicaId +
                    " for seq=" + msg.getSequenceNumber());
            return commitVotes.size() >= (2 * f + 1); // Return current quorum status
        }

        // Add the vote and message
        commitVotes.add(replicaId);
        commitMessages.put(replicaId, msg);

        // Check if quorum reached
        int threshold = 2 * f + 1;
        boolean quorumReached = commitVotes.size() >= threshold;

        if (quorumReached && commitVotes.size() == threshold) {
            System.out.println("Commit quorum reached for seq=" + msg.getSequenceNumber() +
                    " with " + commitVotes.size() + " votes");
        }

        return quorumReached;
    }

    public Collection<PrepareMessage> getPrepareMessages() {
        return prepareMessages.values();
    }

    public Collection<CommitMessage> getCommitMessages() {
        return commitMessages.values();
    }

    public synchronized void replaceRequestAndDigest(ClientRequest req, ByteString digest) {
        this.request = req;
        this.requestDigest = digest;
    }

    public synchronized void clearVotes() {
        prepareVotes.clear();
        commitVotes.clear();
        prepareMessages.clear();
        commitMessages.clear();
        preparedCertificateView = null;
        commitCertificateView = null;
    }
}

