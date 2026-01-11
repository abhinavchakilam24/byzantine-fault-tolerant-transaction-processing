package org.example.client;

import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Manages timeout for a single client request.
 * Each request gets its own independent timer.
 * Per PDF requirements: "manage 10 separate timers"
 */
public class ClientTimer {
    private final String clientId;
    private final long timestamp;
    private final long timeoutMs;
    private final ScheduledExecutorService scheduler;
    private ScheduledFuture<?> timerFuture;
    private final AtomicBoolean completed = new AtomicBoolean(false);
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final Runnable onTimeout;

    /**
     * Creates a new timer for a client request.
     * @param clientId The client ID (e.g., "A", "B", "C")
     * @param timestamp The request timestamp
     * @param timeoutMs Timeout duration in milliseconds
     * @param onTimeout Callback to execute when timer expires
     */
    public ClientTimer(String clientId, long timestamp, long timeoutMs, Runnable onTimeout) {
        this.clientId = clientId;
        this.timestamp = timestamp;
        this.timeoutMs = timeoutMs;
        this.onTimeout = onTimeout;
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            t.setName("Timer-" + clientId + "-" + timestamp);
            return t;
        });
    }

    /**
     * Starts the timer. When it expires, the onTimeout callback is executed.
     */
    public void start() {
        if (timerFuture != null) {
            throw new IllegalStateException("Timer already started for " + clientId + ":" + timestamp);
        }

//        System.out.println("[ClientTimer] Starting timer for " + clientId + ":" + timestamp +
//                " (timeout: " + timeoutMs + "ms)");

        timerFuture = scheduler.schedule(() -> {
            if (!completed.get() && !cancelled.get()) {
//                System.err.println("[ClientTimer] ⏰ TIMEOUT for " + clientId + ":" + timestamp +
//                        " after " + timeoutMs + "ms");
                completed.set(true);
                onTimeout.run();
            }
        }, timeoutMs, TimeUnit.MILLISECONDS);
    }

    /**
     * Cancels the timer (call this when request completes successfully).
     */
    public void cancel() {
        if (cancelled.getAndSet(true)) {
            return; // Already cancelled
        }

        completed.set(true);
        if (timerFuture != null) {
            timerFuture.cancel(false);
        }
        scheduler.shutdown();
        //System.out.println("[ClientTimer] Cancelled timer for " + clientId + ":" + timestamp);
    }

    /**
     * Checks if timer was cancelled (successful completion).
     */
    public boolean isCancelled() {
        return cancelled.get();
    }

    public String getClientId() {
        return clientId;
    }

    public long getTimestamp() {
        return timestamp;
    }
}