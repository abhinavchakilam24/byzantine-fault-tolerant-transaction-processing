package org.example.server;

import io.grpc.stub.StreamObserver;
import io.grpc.Status;
import org.example.pbft.grpc.*;
import com.google.protobuf.Empty;

/**
 * Implements the gRPC service for handling requests initiated by clients.
 */
public class ClientServiceImpl extends ClientServiceGrpc.ClientServiceImplBase {

    private final Node nodeLogic;

    public ClientServiceImpl(Node nodeLogic) {
        this.nodeLogic = nodeLogic;
    }

    @Override
    public void submitTransfer(ClientRequest request, StreamObserver<ClientReply> responseObserver) {
        if (!nodeLogic.isActiveForSet()) {
            responseObserver.onError(Status.UNAVAILABLE.withDescription("Node disabled for this set").asRuntimeException());
            return;
        }
        // Crashed nodes still receive and send back ACK, just don't process properly
        ClientReply reply = nodeLogic.handleSubmitTransfer(request);
        responseObserver.onNext(reply);
        responseObserver.onCompleted();
    }

    @Override
    public void getBalance(ClientRequest request, StreamObserver<ClientReply> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            responseObserver.onError(Status.UNAVAILABLE.withDescription("Node disabled for this set").asRuntimeException());
            return;
        }
        ClientReply reply = nodeLogic.handleGetBalance(request);
        responseObserver.onNext(reply);
        responseObserver.onCompleted();
    }

    @Override
    public void reset(Empty request, StreamObserver<Empty> responseObserver) {
        nodeLogic.resetState();
        System.out.println("Node " + nodeLogic.getNodeId() + ": State reset completed.");
        responseObserver.onNext(Empty.newBuilder().build());
        responseObserver.onCompleted();
    }

    @Override
    public void configureLiveNodes(ConfigureLiveNodesRequest request, StreamObserver<Ack> responseObserver) {
        nodeLogic.applyLiveNodesConfig(request.getLiveNodeIdsList());
        responseObserver.onNext(Ack.newBuilder().setSuccess(true).build());
        responseObserver.onCompleted();
    }

    @Override
    public void configureAttacks(ConfigureAttacksRequest request, StreamObserver<Ack> responseObserver) {
        nodeLogic.applyAttackConfig(request.getEnabled(), request.getByzantineNodeIdsList(), request.getAttacksSpec());
        responseObserver.onNext(Ack.newBuilder().setSuccess(true).build());
        responseObserver.onCompleted();
    }

    @Override
    public void printDB(PrintRequest request, StreamObserver<DBResponse> responseObserver) {
        DBResponse response = nodeLogic.getDB();
        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }

    @Override
    public void printLog(PrintRequest request, StreamObserver<LogResponse> responseObserver) {
        LogResponse response = nodeLogic.getLog();
        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }

    @Override
    public void printStatus(PrintStatusRequest request, StreamObserver<StatusResponse> responseObserver) {
        StatusResponse response = nodeLogic.getStatus(request.getSequenceNumber());
        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }

    @Override
    public void printView(PrintRequest request, StreamObserver<ViewResponse> responseObserver) {
        ViewResponse response = nodeLogic.getView();
        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }

    @Override
    public void printCheckpoint(PrintRequest request, StreamObserver<CheckpointResponse> responseObserver) {
        CheckpointResponse response = nodeLogic.getCheckpoint();
        responseObserver.onNext(response);
        responseObserver.onCompleted();
    }
}

