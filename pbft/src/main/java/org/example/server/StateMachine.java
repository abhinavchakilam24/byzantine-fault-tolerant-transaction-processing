package org.example.server;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Manages the bank state machine with persistent CSV storage.
 */
public class StateMachine {

    private final int nodeId;
    private final Map<String, Long> balances;
    // SmallBank state
    private final Map<String, Long> sbChecking;
    private final Map<String, Long> sbSavings;
    private final ReentrantReadWriteLock lock;

    // CSV file configuration
    private static final String STORAGE_DIR = "persistent_storage";
    private final String csvFilePath;

    // Transaction log file
    private final String transactionLogPath;

    // Thread-safe cleanup flag using AtomicBoolean for better visibility
    private static final AtomicBoolean globalCleanupDone = new AtomicBoolean(false);
    private static final Object cleanupLock = new Object();

    /**
     * Creates a new state machine for the given node.
     * @param nodeId The ID of the node owning this state machine
     */
    public StateMachine(int nodeId) {
        this.nodeId = nodeId;
        this.balances = new ConcurrentHashMap<>();
        this.sbChecking = new ConcurrentHashMap<>();
        this.sbSavings = new ConcurrentHashMap<>();
        this.lock = new ReentrantReadWriteLock();

        // Initialize file paths
        this.csvFilePath = STORAGE_DIR + File.separator + "node" + nodeId + "_state.csv";
        this.transactionLogPath = STORAGE_DIR + File.separator + "node" + nodeId + "_transactions.csv";

        // Create storage directory if it doesn't exist
        createStorageDirectory();

        // Clean up old CSV files on first instantiation
        cleanupOldCsvFiles();

        // Initialize with default state
        initializeDefaultState();
    }

    /**
     * Creates the persistent storage directory.
     * Thread-safe - multiple threads can safely call this.
     */
    private void createStorageDirectory() {
        try {
            Path dirPath = Paths.get(STORAGE_DIR);
            // Files.createDirectories is atomic and thread-safe
            Files.createDirectories(dirPath);
            System.out.println("Node " + nodeId + ": Storage directory ready: " + STORAGE_DIR);
        } catch (FileAlreadyExistsException e) {
            // Directory already exists - this is fine
        } catch (IOException e) {
            System.err.println("Node " + nodeId + ": Failed to create storage directory: " + e.getMessage());
            throw new RuntimeException("Cannot create storage directory", e);
        }
    }

    /**
     * Cleans up all old CSV files from previous runs.
     * Thread-safe - only one thread will perform cleanup even if multiple nodes start simultaneously.
     * Uses AtomicBoolean and synchronized block to prevent race conditions.
     */
    private void cleanupOldCsvFiles() {
        if (globalCleanupDone.get()) {
            return;
        }

        synchronized (cleanupLock) {
            if (globalCleanupDone.get()) {
                return;
            }

            System.out.println("Node " + nodeId + ": Cleaning up old CSV files from previous run...");

            try {
                File storageDir = new File(STORAGE_DIR);

                if (!storageDir.exists() || !storageDir.isDirectory()) {
                    System.out.println("Node " + nodeId + ": No storage directory found, nothing to clean");
                    globalCleanupDone.set(true);
                    return;
                }

                File[] files = storageDir.listFiles((dir, name) -> name.endsWith(".csv"));

                if (files == null) {
                    System.err.println("Node " + nodeId + ": Failed to list files in storage directory");
                    globalCleanupDone.set(true);
                    return;
                }

                if (files.length == 0) {
                    System.out.println("Node " + nodeId + ": No old CSV files found");
                    globalCleanupDone.set(true);
                    return;
                }

                int deletedCount = 0;
                int failedCount = 0;

                for (File file : files) {
                    try {
                        Path filePath = file.toPath();
                        Files.deleteIfExists(filePath);
                        deletedCount++;
                        System.out.println("  Deleted: " + file.getName());
                    } catch (IOException e) {
                        failedCount++;
                        System.err.println("  Failed to delete " + file.getName() + ": " + e.getMessage());
                    }
                }

                System.out.println("Node " + nodeId + ": Cleanup complete. Deleted: " +
                        deletedCount + ", Failed: " + failedCount);

            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": Error during cleanup: " + e.getMessage());
                e.printStackTrace();
            } finally {
                globalCleanupDone.set(true);
            }
        }
    }

    /**
     * Initializes the state machine with default balances (A-J = 10).
     */
    public void initializeDefaultState() {
        lock.writeLock().lock();
        try {
            balances.clear();

            for (char c = 'A'; c <= 'J'; c++) {
                balances.put(String.valueOf(c), 10L);
            }

            sbChecking.clear();
            sbSavings.clear();
            for (char c = 'A'; c <= 'J'; c++) {
                sbChecking.put(String.valueOf(c), 10L);
                sbSavings.put(String.valueOf(c), 0L);
            }

            System.out.println("Node " + nodeId + ": State machine initialized with default balances");

            saveStateToCsv();

            initializeTransactionLog(true);

        } catch (Exception e) {
            System.err.println("Node " + nodeId + ": CRITICAL - Failed to initialize state: " + e.getMessage());
            e.printStackTrace();
            throw new RuntimeException("Failed to initialize state machine", e);
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Executes a transfer transaction.
     * @param from Sender account ID
     * @param to Receiver account ID
     * @param amount Amount to transfer
     * @param sequenceNumber Sequence number of this transaction
     * @param view Current view number
     * @return TransactionResult indicating success or failure
     */
    public TransactionResult executeTransfer(String from, String to, long amount,
                                             long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            // Validate accounts exist
            if (!balances.containsKey(from) || !balances.containsKey(to)) {
                String error = "Account not found: " +
                        (!balances.containsKey(from) ? from : to);
                System.err.println("Node " + nodeId + ": " + error);

                try {
                    logTransaction(sequenceNumber, view, "TRANSFER", from, to, amount,
                            false, error, balances.getOrDefault(from, 0L),
                            balances.getOrDefault(to, 0L));
                } catch (Exception e) {
                    System.err.println("Node " + nodeId + ": Failed to log transaction: " + e.getMessage());
                }

                return new TransactionResult(false, error);
            }

            long fromBalance = balances.get(from);
            long toBalance = balances.get(to);

            // Check sufficient funds
            if (fromBalance < amount) {
                String error = "Insufficient funds";
                System.err.println("Node " + nodeId + ": seq=" + sequenceNumber +
                        " - Insufficient funds. " + from + " has " + fromBalance +
                        " but needs " + amount);

                try {
                    logTransaction(sequenceNumber, view, "TRANSFER", from, to, amount,
                            false, error, fromBalance, toBalance);
                } catch (Exception e) {
                    System.err.println("Node " + nodeId + ": Failed to log transaction: " + e.getMessage());
                }

                return new TransactionResult(false, error);
            }

            long newFromBalance = fromBalance - amount;
            long newToBalance = toBalance + amount;

            balances.put(from, newFromBalance);
            balances.put(to, newToBalance);

            System.out.println("Node " + nodeId + ": Executed seq=" + sequenceNumber +
                    ". " + from + "(" + newFromBalance + "), " +
                    to + "(" + newToBalance + ")");

            saveStateToCsv();

            try {
                logTransaction(sequenceNumber, view, "TRANSFER", from, to, amount,
                        true, "", newFromBalance, newToBalance);
            } catch (Exception e) {
                System.err.println("Node " + nodeId + ": Failed to log transaction: " + e.getMessage());
            }

            return new TransactionResult(true, "");

        } catch (Exception e) {
            System.err.println("Node " + nodeId + ": CRITICAL - Transaction execution failed: " + e.getMessage());
            e.printStackTrace();
            return new TransactionResult(false, "Internal error: " + e.getMessage());
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Reads the balance of an account (read-only operation).
     * @param accountId The account to query
     * @return The current balance, or 0 if account doesn't exist
     */
    public long getBalance(String accountId) {
        lock.readLock().lock();
        try {
            return balances.getOrDefault(accountId, 0L);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Gets all current balances (for PrintDB).
     * @return Immutable copy of current balances
     */
    public Map<String, Long> getAllBalances() {
        lock.readLock().lock();
        try {
            // Return a defensive copy to prevent external modification
            return Collections.unmodifiableMap(new HashMap<>(balances));
        } finally {
            lock.readLock().unlock();
        }
    }

    // SmallBank Helpers
    public long sbGetCombinedBalance(String accountId) {
        lock.readLock().lock();
        try {
            long c = sbChecking.getOrDefault(accountId, 0L);
            long s = sbSavings.getOrDefault(accountId, 0L);
            return c + s;
        } finally {
            lock.readLock().unlock();
        }
    }

    public Map<String, Long> sbGetAllCombinedBalances() {
        lock.readLock().lock();
        try {
            Map<String, Long> m = new HashMap<>();
            for (char ch = 'A'; ch <= 'J'; ch++) {
                String id = String.valueOf(ch);
                long c = sbChecking.getOrDefault(id, 0L);
                long s = sbSavings.getOrDefault(id, 0L);
                m.put(id, c + s);
            }
            return Collections.unmodifiableMap(m);
        } finally {
            lock.readLock().unlock();
        }
    }

    public TransactionResult sbDepositChecking(String accountId, long amount,
                                               long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            if (!sbChecking.containsKey(accountId)) {
                String err = "Account not found: " + accountId;
                try { logTransaction(sequenceNumber, view, "SB_DEPOSIT_CHECKING", accountId, "", amount, false, err, 0L, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long newBal = sbChecking.get(accountId) + amount;
            sbChecking.put(accountId, newBal);
            saveStateToCsv();
            try { logTransaction(sequenceNumber, view, "SB_DEPOSIT_CHECKING", accountId, "", amount, true, "", newBal, 0L); } catch (Exception ignored) {}
            return new TransactionResult(true, "");
        } finally { lock.writeLock().unlock(); }
    }

    public TransactionResult sbTransactSavings(String accountId, long amount,
                                               long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            if (!sbSavings.containsKey(accountId)) {
                String err = "Account not found: " + accountId;
                try { logTransaction(sequenceNumber, view, "SB_TRANSACT_SAVINGS", accountId, "", amount, false, err, 0L, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long cur = sbSavings.get(accountId);
            long next = cur + amount; // negative amount means withdraw
            if (next < 0) {
                String err = "Insufficient savings";
                try { logTransaction(sequenceNumber, view, "SB_TRANSACT_SAVINGS", accountId, "", amount, false, err, cur, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            sbSavings.put(accountId, next);
            saveStateToCsv();
            try { logTransaction(sequenceNumber, view, "SB_TRANSACT_SAVINGS", accountId, "", amount, true, "", next, 0L); } catch (Exception ignored) {}
            return new TransactionResult(true, "");
        } finally { lock.writeLock().unlock(); }
    }

    public TransactionResult sbWriteCheck(String accountId, long amount,
                                          long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            if (!sbChecking.containsKey(accountId)) {
                String err = "Account not found: " + accountId;
                try { logTransaction(sequenceNumber, view, "SB_WRITECHECK", accountId, "", amount, false, err, 0L, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long cur = sbChecking.get(accountId);
            if (cur < amount) {
                String err = "Insufficient checking";
                try { logTransaction(sequenceNumber, view, "SB_WRITECHECK", accountId, "", amount, false, err, cur, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long next = cur - amount;
            sbChecking.put(accountId, next);
            saveStateToCsv();
            try { logTransaction(sequenceNumber, view, "SB_WRITECHECK", accountId, "", amount, true, "", next, 0L); } catch (Exception ignored) {}
            return new TransactionResult(true, "");
        } finally { lock.writeLock().unlock(); }
    }

    public TransactionResult sbSendPayment(String fromId, String toId, long amount,
                                           long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            if (!sbChecking.containsKey(fromId) || !sbChecking.containsKey(toId)) {
                String err = "Account not found";
                try { logTransaction(sequenceNumber, view, "SB_SEND_PAYMENT", fromId, toId, amount, false, err, 0L, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long fromBal = sbChecking.get(fromId);
            if (fromBal < amount) {
                String err = "Insufficient checking";
                try { logTransaction(sequenceNumber, view, "SB_SEND_PAYMENT", fromId, toId, amount, false, err, fromBal, sbChecking.get(toId)); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            sbChecking.put(fromId, fromBal - amount);
            sbChecking.put(toId, sbChecking.get(toId) + amount);
            saveStateToCsv();
            try { logTransaction(sequenceNumber, view, "SB_SEND_PAYMENT", fromId, toId, amount, true, "", sbChecking.get(fromId), sbChecking.get(toId)); } catch (Exception ignored) {}
            return new TransactionResult(true, "");
        } finally { lock.writeLock().unlock(); }
    }

    public TransactionResult sbAmalgamate(String fromId, String toId,
                                          long sequenceNumber, long view) {
        lock.writeLock().lock();
        try {
            if (!sbSavings.containsKey(fromId) || !sbChecking.containsKey(toId)) {
                String err = "Account not found";
                try { logTransaction(sequenceNumber, view, "SB_AMALGAMATE", fromId, toId, 0L, false, err, 0L, 0L); } catch (Exception ignored) {}
                return new TransactionResult(false, err);
            }
            long amt = sbSavings.get(fromId);
            sbSavings.put(fromId, 0L);
            sbChecking.put(toId, sbChecking.get(toId) + amt);
            saveStateToCsv();
            try { logTransaction(sequenceNumber, view, "SB_AMALGAMATE", fromId, toId, amt, true, "", sbSavings.get(fromId), sbChecking.get(toId)); } catch (Exception ignored) {}
            return new TransactionResult(true, "");
        } finally { lock.writeLock().unlock(); }
    }

    public void reset() {
        initializeDefaultState();
        System.out.println("Node " + nodeId + ": State machine reset to initial state");
    }

    private void saveStateToCsv() {

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(csvFilePath))) {
            writer.write("AccountID,Balance");
            writer.newLine();

            // Write balances in sorted order (A-J)
            List<Map.Entry<String, Long>> sortedEntries = new ArrayList<>(balances.entrySet());
            sortedEntries.sort(Map.Entry.comparingByKey());

            for (Map.Entry<String, Long> entry : sortedEntries) {
                writer.write(entry.getKey() + "," + entry.getValue());
                writer.newLine();
            }

            writer.flush();
            System.out.println("Node " + nodeId + ": State persisted to " + csvFilePath);

        } catch (IOException e) {
            System.err.println("Node " + nodeId + ": CRITICAL - Failed to save state to CSV: " + e.getMessage());
            e.printStackTrace();
        }
    }


    /**
     * Initializes the transaction log file with headers.
     * Must be called while holding write lock.
     * @param clearExisting If true, clears existing log and starts fresh
     */
    private void initializeTransactionLog(boolean clearExisting) {
        File file = new File(transactionLogPath);

        if (clearExisting || !file.exists() || file.length() == 0) {
            try (BufferedWriter writer = new BufferedWriter(new FileWriter(transactionLogPath, false))) {
                writer.write("Timestamp,SequenceNumber,View,Type,From,To,Amount,Success,ErrorMessage,FromBalanceAfter,ToBalanceAfter");
                writer.newLine();
                writer.flush();

                if (clearExisting && file.exists()) {
                    System.out.println("Node " + nodeId + ": Transaction log CLEARED and reinitialized at " + transactionLogPath);
                } else {
                    System.out.println("Node " + nodeId + ": Transaction log initialized at " + transactionLogPath);
                }
            } catch (IOException e) {
                System.err.println("Node " + nodeId + ": Failed to initialize transaction log: " + e.getMessage());
                e.printStackTrace();
            }
        }
    }

    /**
     * Appends a transaction to the transaction log.
     */
    private void logTransaction(long sequenceNumber, long view, String type,
                                String from, String to, long amount,
                                boolean success, String errorMessage,
                                long fromBalanceAfter, long toBalanceAfter) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(transactionLogPath, true))) {
            String timestamp = String.valueOf(System.currentTimeMillis());

            String escapedError = errorMessage.replace(",", ";").replace("\"", "'");

            String logEntry = String.join(",",
                    timestamp,
                    String.valueOf(sequenceNumber),
                    String.valueOf(view),
                    type,
                    from,
                    to,
                    String.valueOf(amount),
                    String.valueOf(success),
                    escapedError,
                    String.valueOf(fromBalanceAfter),
                    String.valueOf(toBalanceAfter)
            );

            writer.write(logEntry);
            writer.newLine();
            writer.flush();

        } catch (IOException e) {
            System.err.println("Node " + nodeId + ": Failed to log transaction: " + e.getMessage());
        }
    }

    /**
     * Gets the current node ID.
     * @return The node ID
     */
    public int getNodeId() {
        return nodeId;
    }

    /**
         * Result of a transaction execution.
         * Immutable and thread-safe.
         */
        public record TransactionResult(boolean success, String errorMessage) {
            public TransactionResult(boolean success, String errorMessage) {
                this.success = success;
                this.errorMessage = errorMessage != null ? errorMessage : "";
            }

            @Override
            public String toString() {
                return "TransactionResult{success=" + success +
                        (errorMessage.isEmpty() ? "" : ", error='" + errorMessage + "'") + "}";
            }
        }
}