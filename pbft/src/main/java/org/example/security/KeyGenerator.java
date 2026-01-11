package org.example.security;

import java.io.File;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * A one-time utility to generate and save key pairs for all nodes (1-7)
 * and clients (A-J) into structured subdirectories within the 'keys' folder.
 * Run this once to create all necessary .key and .pub files.
 */
public class KeyGenerator {

    // Node key directories
    private static final String NODE_BASE_DIR = "keys" + File.separator + "node";
    private static final String NODE_PRIVATE_DIR = NODE_BASE_DIR + File.separator + "private";
    private static final String NODE_PUBLIC_DIR = NODE_BASE_DIR + File.separator + "public";

    // Client key directories
    private static final String CLIENT_BASE_DIR = "keys" + File.separator + "client";
    private static final String CLIENT_PRIVATE_DIR = CLIENT_BASE_DIR + File.separator + "private";
    private static final String CLIENT_PUBLIC_DIR = CLIENT_BASE_DIR + File.separator + "public";


    public static void main(String[] args) {
        int N = 7;

        System.out.println("Generating keys for " + N + " nodes...");

        try {
            // Create node directories
            new File(NODE_BASE_DIR).mkdirs();
            new File(NODE_PRIVATE_DIR).mkdirs();
            new File(NODE_PUBLIC_DIR).mkdirs();

            // Generate node keys
            for (int i = 1; i <= N; i++) {
                KeyPair keyPair = SignatureUtil.generateKeyPair();
                PrivateKey privateKey = keyPair.getPrivate();
                PublicKey publicKey = keyPair.getPublic();

                String privateKeyFile = NODE_PRIVATE_DIR + File.separator + "node" + i + ".key";
                String publicKeyFile = NODE_PUBLIC_DIR + File.separator + "node" + i + ".pub";

                SignatureUtil.saveKey(privateKey, privateKeyFile);
                SignatureUtil.saveKey(publicKey, publicKeyFile);

                System.out.println("Saved Node Key: " + privateKeyFile + " and " + publicKeyFile);
            }

            // Generate client keys (A-J)
            System.out.println("\nGenerating keys for 10 clients (A-J)...");

            // Create client directories
            new File(CLIENT_BASE_DIR).mkdirs();
            new File(CLIENT_PRIVATE_DIR).mkdirs();
            new File(CLIENT_PUBLIC_DIR).mkdirs();

            for (char c = 'A'; c <= 'J'; c++) {
                String clientId = String.valueOf(c);
                KeyPair keyPair = SignatureUtil.generateKeyPair();
                PrivateKey privateKey = keyPair.getPrivate();
                PublicKey publicKey = keyPair.getPublic();

                String privateKeyFile = CLIENT_PRIVATE_DIR + File.separator + clientId + ".key";
                String publicKeyFile = CLIENT_PUBLIC_DIR + File.separator + clientId + ".pub";

                SignatureUtil.saveKey(privateKey, privateKeyFile);
                SignatureUtil.saveKey(publicKey, publicKeyFile);

                System.out.println("Saved Client Key: " + privateKeyFile + " and " + publicKeyFile);
            }


            System.out.println("\nAll keys generated successfully.");
        } catch (Exception e) {
            System.err.println("Error generating or saving keys: " + e.getMessage());
            e.printStackTrace();
        }
    }
}

