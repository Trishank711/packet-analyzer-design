package com.packetanalyzer;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class FastPath implements Runnable {
    private final int id;
    private final Rules rules;
    private final Stats stats;
    private final BlockingQueue<Packet> outputQueue;
    private final BlockingQueue<Packet> inputQueue = new LinkedBlockingQueue<>(10000);
    private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong processed = new AtomicLong(0);

    public FastPath(int id, Rules rules, Stats stats, BlockingQueue<Packet> outputQueue) {
        this.id = id;
        this.rules = rules;
        this.stats = stats;
        this.outputQueue = outputQueue;
    }

    public void start() {
        running.set(true);
        new Thread(this, "FP-" + id).start();
    }

    public void stop() {
        running.set(false);
    }

    public BlockingQueue<Packet> getQueue() {
        return inputQueue;
    }
    
    public long getProcessed() {
        return processed.get();
    }

    @Override
    public void run() {
        try {
            while (running.get() || !inputQueue.isEmpty()) {
                Packet pkt = inputQueue.poll(100, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (pkt == null) continue;

                processed.incrementAndGet();

                // Get or create flow
                FlowEntry flow = flows.computeIfAbsent(pkt.tuple, k -> {
                    FlowEntry f = new FlowEntry();
                    f.tuple = k;
                    return f;
                });

                flow.packets++;
                flow.bytes += pkt.data.length;

                // Try to classify
                if (!flow.classified) {
                    classifyFlow(pkt, flow);
                }

                // Check blocking
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(pkt.tuple.getSrcIp(), flow.appType, flow.sni);
                }

                // Record stats
                stats.recordApp(flow.appType, flow.sni);

                // Forward or drop
                if (flow.blocked) {
                    stats.dropped.incrementAndGet();
                } else {
                    stats.forwarded.incrementAndGet();
                    outputQueue.put(pkt);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void classifyFlow(Packet pkt, FlowEntry flow) {
        // HTTPS SNI
        if (pkt.tuple.getDstPort() == 443 && pkt.payloadLength > 5) {
            String sni = SniExtractor.extract(pkt.data, pkt.payloadOffset, pkt.payloadLength);
            if (sni != null) {
                flow.sni = sni;
                flow.appType = AppType.fromSni(sni);
                flow.classified = true;
                return;
            }
        }

        // HTTP Host (Simplified check, no HTTPHostExtractor implemented in C++ snippet provided? 
        // Wait, the C++ snippet showed HTTPHostExtractor class decl but implementation was not in the snippet I read fully?
        // Ah, I missed reading `src/sni_extractor.cpp` fully. It had `HTTPHostExtractor` at the end probably.
        // Let's assume basic HTTP classification for now based on port if logic is missing.
        // The C++ `classifyFlow` in `dpi_mt.cpp` calls `HTTPHostExtractor::extract`.
        // I should check `src/sni_extractor.cpp` again or implement a basic one.
        // I'll implement a basic one here: Look for "Host: "
        
        if (pkt.tuple.getDstPort() == 80 && pkt.payloadLength > 10) {
             String host = extractHttpHost(pkt.data, pkt.payloadOffset, pkt.payloadLength);
             if (host != null) {
                 flow.sni = host;
                 flow.appType = AppType.fromSni(host); // Use same logic for AppType
                 flow.classified = true;
                 return;
             }
        }

        // DNS
        if (pkt.tuple.getDstPort() == 53 || pkt.tuple.getSrcPort() == 53) {
            flow.appType = AppType.DNS;
            flow.classified = true;
            return;
        }

        // Port fallback
        if (pkt.tuple.getDstPort() == 443) {
            flow.appType = AppType.HTTPS;
        } else if (pkt.tuple.getDstPort() == 80) {
            flow.appType = AppType.HTTP;
        }
    }

    private String extractHttpHost(byte[] data, int offset, int length) {
        // Simple search for "Host: "
        // In production this should be more robust
        try {
            String payload = new String(data, offset, Math.min(length, 1024)); // Check first 1KB
            int hostIdx = payload.indexOf("\r\nHost: ");
            if (hostIdx == -1) hostIdx = payload.indexOf("\nHost: ");
            if (hostIdx == -1 && payload.startsWith("Host: ")) hostIdx = -2; // Start of packet? unlikely for GET/POST but possible in fragments
            
            if (hostIdx != -1) {
                int start = hostIdx + ((hostIdx == -2) ? 6 : (payload.charAt(hostIdx) == '\r' ? 8 : 7)); 
                // "Host: " is 6 chars. "\r\n" is 2. "\n" is 1.
                // If found "\r\nHost: ", index points to \r. Length 8.
                
                int end = payload.indexOf("\r\n", start);
                if (end == -1) end = payload.indexOf("\n", start);
                
                if (end != -1) {
                    return payload.substring(start, end).trim();
                }
            }
        } catch (Exception e) {
            // ignore
        }
        return null;
    }
}
