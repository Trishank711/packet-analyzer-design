package com.packetanalyzer;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

public class DpiEngine {
    
    public static class Config {
        public int numLbs = 2;
        public int fpsPerLb = 2;
    }

    private final Config config;
    private final Rules rules = new Rules();
    private final Stats stats = new Stats();
    private final BlockingQueue<Packet> outputQueue = new LinkedBlockingQueue<>(10000);
    private final List<FastPath> fps = new ArrayList<>();
    private final List<LoadBalancer> lbs = new ArrayList<>();

    public DpiEngine(Config config) {
        this.config = config;
        int totalFps = config.numLbs * config.fpsPerLb;

        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Java Edition)                   ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d     ║%n", 
                config.numLbs, config.fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        // Create FPs
        for (int i = 0; i < totalFps; i++) {
            fps.add(new FastPath(i, rules, stats, outputQueue));
        }

        // Create LBs
        for (int lb = 0; lb < config.numLbs; lb++) {
            List<FastPath> lbFps = new ArrayList<>();
            int start = lb * config.fpsPerLb;
            for (int i = 0; i < config.fpsPerLb; i++) {
                lbFps.add(fps.get(start + i));
            }
            lbs.add(new LoadBalancer(lb, lbFps));
        }
    }

    public void blockIP(String ip) { rules.blockIP(ip); }
    public void blockApp(String app) { rules.blockApp(app); }
    public void blockDomain(String dom) { rules.blockDomain(dom); }

    public boolean process(String inputFile, String outputFile) {
        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            if (!reader.open(inputFile)) return false;
            
            // Write Global Header
            if (!writer.open(outputFile, reader.getGlobalHeader())) return false;

            // Start threads
            for (FastPath fp : fps) fp.start();
            for (LoadBalancer lb : lbs) lb.start();

            // Output thread
            AtomicBoolean outputRunning = new AtomicBoolean(true);
            Thread outputThread = new Thread(() -> {
                try {
                    while (outputRunning.get() || !outputQueue.isEmpty()) {
                        Packet pkt = outputQueue.poll(50, java.util.concurrent.TimeUnit.MILLISECONDS);
                        if (pkt != null) {
                            RawPacket raw = new RawPacket();
                            raw.header.tsSec = pkt.tsSec;
                            raw.header.tsUsec = pkt.tsUsec;
                            raw.data = pkt.data;
                            writer.writePacket(raw);
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }, "Output-Writer");
            outputThread.start();

            System.out.println("[Reader] Processing packets...");
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            long pktId = 0;

            while (reader.readNextPacket(raw)) {
                // Re-allocate raw.data wrapper for next read? 
                // PcapReader allocates new byte[] for data.
                // RawPacket object is reused but data is replaced.
                
                if (!PacketParser.parse(raw, parsed)) continue;
                if (!parsed.hasIp || (!parsed.hasTcp && !parsed.hasUdp)) continue;

                Packet pkt = new Packet();
                pkt.id = pktId++;
                pkt.tsSec = raw.header.tsSec;
                pkt.tsUsec = raw.header.tsUsec;
                pkt.tcpFlags = parsed.tcpFlags;
                pkt.data = raw.data; // Transfer ownership (PcapReader creates new array each time)
                
                // Tuple
                pkt.tuple = new FiveTuple(
                        parseIp(parsed.srcIp), parseIp(parsed.destIp),
                        parsed.srcPort, parsed.destPort, (byte)parsed.protocol
                );
                
                pkt.payloadOffset = parsed.payloadOffset;
                pkt.payloadLength = parsed.payloadLength;

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(pkt.data.length);
                if (parsed.hasTcp) stats.tcpPackets.incrementAndGet();
                else if (parsed.hasUdp) stats.udpPackets.incrementAndGet();

                // Dispatch to LB
                int hash = Math.abs(pkt.tuple.hashCode());
                int lbIdx = hash % lbs.size();
                lbs.get(lbIdx).getQueue().put(pkt);
                
                // Reset raw for next read (create new instance or just let PcapReader handle it)
                raw = new RawPacket(); // Safer to allocate new one to avoid reference issues if queue is slow?
                // Actually PcapReader allocates `packet.data` each time.
                // But `raw.header` is reused.
                // `Packet` copies `tsSec` etc. so header reuse is fine.
                // `raw.data` is moved to `Packet`.
                // PcapReader.readNextPacket overwrites `raw.data`.
                // If `PcapReader` overwrites `raw.data` with a NEW array, then it's fine.
                // My `PcapReader` implementation does `packet.data = dataBuffer.array();`.
                // So it's a new array. Safe.
            }

            System.out.println("[Reader] Done reading " + pktId + " packets");
            
            // Wait for queues to drain
            Thread.sleep(500);

            // Stop threads
            for (LoadBalancer lb : lbs) lb.stop();
            for (FastPath fp : fps) fp.stop();

            outputRunning.set(false);
            outputThread.join();

            printReport();
            return true;

        } catch (Exception e) {
            e.printStackTrace();
            return false;
        }
    }

    private int parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return 0;
        int result = 0;
        for (int i = 0; i < 4; i++) {
            result |= (Integer.parseInt(parts[i]) & 0xFF) << (i * 8); // Little Endian storage for int? 
            // Wait, parseIp in C++:
            // if (c == '.') { result |= (octet << shift); shift += 8; octet = 0; }
            // 192.168.1.1 -> 192 | (168<<8) | ...
            // That's Little Endian.
            // My FiveTuple uses int.
            // My PacketParser uses Big Endian to String.
            // If I parse String back to Int using Little Endian logic, it matches C++.
            // 192.168.1.1 string -> 192 + (168<<8) + ...
            // So yes, (i*8).
        }
        return result;
    }

    private void printReport() {
        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                        ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %12d                           ║%n", stats.totalPackets.get());
        System.out.printf("║ Total Bytes:        %12d                           ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:        %12d                           ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:        %12d                           ║%n", stats.udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:          %12d                           ║%n", stats.forwarded.get());
        System.out.printf("║ Dropped:            %12d                           ║%n", stats.dropped.get());
        
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                             ║");
        for (int i = 0; i < lbs.size(); i++) {
            System.out.printf("║   LB%d dispatched:   %12d                           ║%n", i, lbs.get(i).getDispatched());
        }
        for (int i = 0; i < fps.size(); i++) {
            System.out.printf("║   FP%d processed:    %12d                           ║%n", i, fps.get(i).getProcessed());
        }
        
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        long total = stats.totalPackets.get();
        stats.getAppCounts().entrySet().stream()
            .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
            .forEach(entry -> {
                double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0;
                int barLen = (int)(pct / 5);
                StringBuilder bar = new StringBuilder();
                for(int i=0; i<barLen; i++) bar.append("#");
                
                System.out.printf("║ %-15s %8d %5.1f%% %-20s  ║%n", 
                        entry.getKey().toString(), entry.getValue(), pct, bar.toString());
            });

        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        
        if (!stats.getDetectedSnis().isEmpty()) {
            System.out.println("\n[Detected Domains/SNIs]");
            stats.getDetectedSnis().forEach((sni, app) -> 
                System.out.println("  - " + sni + " -> " + app)
            );
        }
    }
}
