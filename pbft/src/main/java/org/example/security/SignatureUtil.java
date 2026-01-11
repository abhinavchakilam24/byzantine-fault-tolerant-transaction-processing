package org.example.security;

import java.io.*;
import java.security.*;

/**
 * A utility class for handling all cryptographic operations, such as
 * key generation, signing, verification, and loading/saving keys.
 */
public class SignatureUtil {

    private static final String SIGNING_ALGORITHM = "Ed25519";
    private static final String KEY_ALGORITHM = "Ed25519";

    /**
     * Generates a new RSA key pair.
     * @return A KeyPair object containing a public and private key.
     */
    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(KEY_ALGORITHM);

            return kpg.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("Could not find Ed25519 algorithm", e);
        }
    }

    /**
     * Signs a byte array message with a private key.
     * @param privateKey The private key to sign with.
     * @param message The message to sign.
     * @return The resulting signature as a byte array.
     */
    public static byte[] sign(PrivateKey privateKey, byte[] message) {
        try {
            Signature sig = Signature.getInstance(SIGNING_ALGORITHM);
            sig.initSign(privateKey);
            sig.update(message);
            return sig.sign();
        } catch (Exception e) {
            throw new RuntimeException("Error while signing data", e);
        }
    }

    /**
     * Verifies a signature against a message and a public key.
     * @param publicKey The public key corresponding to the private key used for signing.
     * @param message The original message that was signed.
     * @param signature The signature to verify.
     * @return true if the signature is valid, false otherwise.
     */
    public static boolean verify(PublicKey publicKey, byte[] message, byte[] signature) {
        try {
            Signature sig = Signature.getInstance(SIGNING_ALGORITHM);
            sig.initVerify(publicKey);
            sig.update(message);
            return sig.verify(signature);
        } catch (Exception e) {
            // Log the error in a real application
            //System.err.println("Error during signature verification: " + e.getMessage());
            return false;
        }
    }

    /**
     * Saves a PrivateKey or PublicKey to a file using standard Java serialization.
     * @param key The key to save.
     * @param filePath The file path to save to.
     */
    public static void saveKey(Key key, String filePath) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(filePath)) {
            fos.write(key.getEncoded());
        }
    }

    /**
     * Loads a PrivateKey from a file saved using standard Java serialization.
     * @param filePath The file path to load from.
     * @return The loaded PrivateKey.
     */
    public static PrivateKey loadPrivateKey(String filePath) throws Exception {
        byte[] keyBytes = readKeyFile(filePath);
        java.security.spec.PKCS8EncodedKeySpec keySpec =
                new java.security.spec.PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        return keyFactory.generatePrivate(keySpec);
    }

    /**
     * Loads a PublicKey from a file saved using standard Java serialization.
     * @param filePath The file path to load from.
     * @return The loaded PublicKey.
     */
    public static PublicKey loadPublicKey(String filePath) throws Exception {
        byte[] keyBytes = readKeyFile(filePath);
        java.security.spec.X509EncodedKeySpec keySpec =
                new java.security.spec.X509EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        return keyFactory.generatePublic(keySpec);
    }

    /**
     * Helper method to read raw key bytes from a file.
     * @param filePath The file path to read from.
     * @return The key bytes.
     */
    private static byte[] readKeyFile(String filePath) throws IOException {
        try (FileInputStream fis = new FileInputStream(filePath)) {
            return fis.readAllBytes();
        }
    }
}

