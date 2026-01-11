package org.example.server;

import java.util.concurrent.*;

public class TimerManager {

    private final Node node;
    private final int nodeId;

    // Configuration (in milliseconds)
    private static final long VIEW_TIMEOUT = 5000;

    // Scheduler - created once, reused for entire Node lifetime
    private final ScheduledExecutorService scheduler;

    // Single per-replica timer per PBFT
    private volatile ScheduledFuture<?> viewTimer;
    private volatile long viewForTimer = 0;

    // Lifecycle flag
    private volatile boolean isShutdown = false;

    public TimerManager(Node node, int nodeId) {
        this.node = node;
        this.nodeId = nodeId;
        this.scheduler = Executors.newScheduledThreadPool(
                2,
                new ThreadFactory() {
                    private int counter = 0;
                    @Override
                    public Thread newThread(Runnable r) {
                        Thread t = new Thread(r, "TimerManager-Node" + nodeId + "-" + counter++);
                        t.setDaemon(true);
                        return t;
                    }
                }
        );
        this.isShutdown = false;

        System.out.println("[TIMER-INIT] Node-" + nodeId + " TimerManager created");
    }

    /**
     * Clears all active timers without shutting down the scheduler.
     * Called during test set resets - allows TimerManager to be reused.
     */
    public void reset() {
        System.out.println("[TIMER-RESET] Node-" + nodeId +
                " clearing all timers");

        if (viewTimer != null && !viewTimer.isDone()) {
            viewTimer.cancel(false);
            viewTimer = null;
        }

        System.out.println("[TIMER-RESET] Node-" + nodeId + " reset complete");
    }

    public synchronized void startViewTimer(long view) {
        if (isShutdown || scheduler.isShutdown() || scheduler.isTerminated()) {
            return;
        }
        if (viewTimer != null && !viewTimer.isDone()) {
            viewTimer.cancel(false);
        }
        this.viewForTimer = view;
        System.out.println("[TIMER] Node-" + nodeId + " START VIEW timer | view=" + view + " | timeout=" + VIEW_TIMEOUT + "ms");
        try {
            final long scheduledView = view;
            viewTimer = scheduler.schedule(() -> node.handleViewInactivityTimeout(scheduledView), VIEW_TIMEOUT, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            System.err.println("[TIMER-ERROR] Node-" + nodeId + " failed to schedule VIEW timer | view=" + view + " | " + e.getMessage());
        }
    }

    public synchronized void bumpViewActivity(long view) {
        if (isShutdown || scheduler.isShutdown() || scheduler.isTerminated()) {
            return;
        }
        if (view != viewForTimer || viewTimer == null || viewTimer.isDone()) {
            startViewTimer(view);
            return;
        }
        try {
            viewTimer.cancel(false);
        } catch (Exception ignored) {}
        startViewTimer(view);
    }

    /**
     * Ensure there is a running timer for the given view without resetting the deadline if one is already active.
     * Use this when a backup first observes client traffic and wants to detect a faulty leader without being
     * disturbed by repeated client retries.
     */
    public synchronized void ensureViewTimer(long view) {
        if (isShutdown || scheduler.isShutdown() || scheduler.isTerminated()) {
            return;
        }
        if (view != viewForTimer || viewTimer == null || viewTimer.isDone()) {
            startViewTimer(view);
        }
    }

    public synchronized void cancelViewTimer() {
        if (viewTimer != null && !viewTimer.isDone()) {
            boolean cancelled = viewTimer.cancel(false);
            System.out.println("[TIMER] Node-" + nodeId + " CANCEL VIEW timer | view=" + viewForTimer + " | success=" + cancelled);
        }
        viewTimer = null;
    }

}