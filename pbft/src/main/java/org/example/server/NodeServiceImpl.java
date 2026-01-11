package org.example.server;

import io.grpc.stub.StreamObserver;
import org.example.pbft.grpc.*;

public class NodeServiceImpl extends NodeServiceGrpc.NodeServiceImplBase {

    private final Node nodeLogic;

    public NodeServiceImpl(Node nodeLogic) {
        this.nodeLogic = nodeLogic;
    }

    private Ack ack() {
        return Ack.newBuilder().setSuccess(true).build();
    }

    @Override
    public void prePrepare(PrePrepareMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging PrePrepare but NOT processing");
            }
            // Simulate inactivity: ACK but do not process
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handlePrePrepare(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void sendPrepare(PrepareMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging SendPrepare but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleSendPrepare(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void broadcastPrepare(CollectedPreparations request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging BroadcastPrepare but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleBroadcastPrepare(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void sendCommit(CommitMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging SendCommit but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleSendCommit(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void broadcastCommit(CollectedCommits request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging BroadcastCommit but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleBroadcastCommit(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void forwardClientRequest(ClientRequest request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging ForwardClientRequest but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleSubmitTransfer(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void viewChange(ViewChangeMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging ViewChange but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleViewChange(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void newView(NewViewMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging NewView but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleNewView(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }

    @Override
    public void sendCheckpoint(CheckpointMessage request, StreamObserver<Ack> responseObserver) {
        if (!nodeLogic.isActiveForSet() || nodeLogic.isCrashedForSet()) {
            if (nodeLogic.isCrashedForSet()) {
                System.out.println("Node " + nodeLogic.getNodeId() + " [BYZANTINE BEHAVIOUR] CRASH attack: acknowledging SendCheckpoint but NOT processing");
            }
            responseObserver.onNext(ack());
            responseObserver.onCompleted();
            return;
        }
        new Thread(() -> nodeLogic.handleSendCheckpoint(request)).start();
        responseObserver.onNext(ack());
        responseObserver.onCompleted();
    }
}
