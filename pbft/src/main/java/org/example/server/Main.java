package org.example.server;

import io.grpc.Server;
import io.grpc.ServerBuilder;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

public class Main {
    private static Map<Integer, String> buildPeerAddresses(int n, int basePort) {
        Map<Integer, String> peers = new HashMap<>();
        for (int i = 1; i <= n; i++) {
            peers.put(i, "127.0.0.1:" + (basePort + i));
        }
        return peers;
    }

    public static void main(String[] args) throws IOException, InterruptedException {
        int n = 7;
        int f = 2;
        int basePort = 50050;

        String env = System.getenv("NODE_ID");
        final int nodeId = (args != null && args.length > 0)
                ? Integer.parseInt(args[0])
                : ((env != null && !env.isEmpty()) ? Integer.parseInt(env) : 0);

        GlobalLogger.init(nodeId);

        int port = basePort + nodeId;
        Map<Integer, String> peerAddresses = buildPeerAddresses(n, basePort);

        Node node = new Node(nodeId, n, f, peerAddresses);

        Server server = ServerBuilder.forPort(port)
                .addService(new NodeServiceImpl(node))
                .addService(new ClientServiceImpl(node))
                .build()
                .start();

        System.out.println("Node " + nodeId + " started on port " + port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            System.out.println("Shutting down node " + nodeId);
            server.shutdown();
        }));

        node.connectToPeers();

        server.awaitTermination();
    }
}
