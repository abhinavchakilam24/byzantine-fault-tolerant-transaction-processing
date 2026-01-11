package org.example.client;

import io.grpc.stub.StreamObserver;
import org.example.pbft.grpc.Ack;
import org.example.pbft.grpc.ClientReply;
import org.example.pbft.grpc.ClientReplyServiceGrpc;

import java.security.PublicKey;

/**
 * gRPC service implementation for receiving replies from nodes.
 * Runs as part of the ClientManager server.
 */
public class ClientReplyServiceImpl extends ClientReplyServiceGrpc.ClientReplyServiceImplBase {

    private final ClientManager manager;

    public ClientReplyServiceImpl(ClientManager manager) {
        this.manager = manager;
    }

    @Override
    public void sendReply(ClientReply reply, StreamObserver<Ack> responseObserver) {
        // Extract identifying information
        String clientId = reply.getClientId();
        long timestamp = reply.getTimestamp();
        int nodeId = reply.getReplicaId();

//        System.out.println("[ClientReplyService] Received reply from node " + nodeId +
//                " for " + clientId + ":" + timestamp);

        // Look up the pending request
        PendingRequest pending = manager.getPendingRequest(clientId, timestamp);

        if (pending != null) {
            // Get node's public key for signature verification
            PublicKey nodeKey = manager.getNodePublicKey(nodeId);

            if (nodeKey != null) {
                pending.addReply(reply, nodeKey, nodeId);
            }
        }

        // Send acknowledgment
        responseObserver.onNext(Ack.newBuilder().setSuccess(true).build());
        responseObserver.onCompleted();
    }
}