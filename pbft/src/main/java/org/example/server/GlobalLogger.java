package org.example.server;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;

public final class GlobalLogger {
    private static volatile boolean initialized = false;
    private static FileOutputStream fileOut;
    private static FileChannel channel;
    private static final Object LOCAL_LOCK = new Object();

    public static synchronized void init(int nodeId) {
        if (initialized) return;
        try {
            File logFile = new File("global_log.txt");
            fileOut = new FileOutputStream(logFile, true);
            channel = fileOut.getChannel();
            File sessionFile = new File("global_log.session");
            boolean isFirstProcess = false;
            try { isFirstProcess = sessionFile.createNewFile(); } catch (Exception ignored) {}
            try { sessionFile.deleteOnExit(); } catch (Exception ignored) {}

            FileLock initLock = null;
            try {
                initLock = channel.lock();
                if (isFirstProcess) {
                    channel.truncate(0);
                    try {
                        String ts = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS").format(new java.util.Date());
                        String header = "=== RUN START " + ts + " by Node " + nodeId + System.lineSeparator();
                        fileOut.write(header.getBytes(StandardCharsets.UTF_8));
                        fileOut.flush();
                    } catch (Exception ignored) {}
                }
            } finally {
                if (initLock != null) {
                    try { initLock.release(); } catch (Exception ignored) {}
                }
            }

            PrintStream originalOut = System.out;
            PrintStream originalErr = System.err;
            System.setOut(new PrintStream(new TeeOutputStream(originalOut, fileOut, channel, nodeId), true, StandardCharsets.UTF_8.name()));
            System.setErr(new PrintStream(new TeeOutputStream(originalErr, fileOut, channel, nodeId), true, StandardCharsets.UTF_8.name()));
            initialized = true;
        } catch (Exception e) {
        }
    }

    private static final class TeeOutputStream extends OutputStream {
        private final PrintStream console;
        private final FileOutputStream fileOut;
        private final FileChannel channel;
        private final int nodeId;
        private final StringBuilder buffer = new StringBuilder(256);
        private final java.text.SimpleDateFormat df = new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");

        TeeOutputStream(PrintStream console, FileOutputStream fileOut, FileChannel channel, int nodeId) {
            this.console = console;
            this.fileOut = fileOut;
            this.channel = channel;
            this.nodeId = nodeId;
        }

        @Override
        public synchronized void write(int b) throws IOException {
            byte[] one = new byte[] { (byte)b };
            write(one, 0, 1);
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) throws IOException {
            console.write(b, off, len);
            String s = new String(b, off, len, StandardCharsets.UTF_8);
            buffer.append(s);
            int idx;
            while ((idx = indexOfNewline(buffer)) >= 0) {
                String line = buffer.substring(0, idx);
                buffer.delete(0, idx + 1);
                writeLine(line);
            }
        }

        private int indexOfNewline(StringBuilder sb) {
            for (int i = 0; i < sb.length(); i++) {
                char c = sb.charAt(i);
                if (c == '\n') return i;
            }
            return -1;
        }

        private void writeLine(String line) throws IOException {
            String ts = df.format(new java.util.Date());
            String cleaned = sanitize(line);
            String record = ts + " [Node " + nodeId + "] " + cleaned + System.lineSeparator();
            byte[] bytes = record.getBytes(StandardCharsets.UTF_8);
            synchronized (LOCAL_LOCK) {
                FileLock lock = null;
                try {
                    lock = channel.lock();
                    fileOut.write(bytes);
                    fileOut.flush();
                } finally {
                    if (lock != null) lock.release();
                }
            }
        }

        private String sanitize(String s) {
            String r = s;
            r = r.replaceAll("\\[(?!(STABLE)\\b)[A-Z][A-Z0-9\\- ]*\\]\\s*", "");
            r = r.replaceAll("\\s{2,}", " ").trim();
            return r;
        }

        @Override
        public synchronized void flush() throws IOException {
            console.flush();
            if (buffer.length() > 0) {
                writeLine(buffer.toString());
                buffer.setLength(0);
            }
        }

        @Override
        public synchronized void close() throws IOException {
            flush();
        }
    }
}
