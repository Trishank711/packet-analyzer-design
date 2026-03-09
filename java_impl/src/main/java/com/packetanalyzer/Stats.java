package com.packetanalyzer;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class Stats {
    public final java.util.concurrent.atomic.AtomicLong totalPackets = new java.util.concurrent.atomic.AtomicLong(0);
    public final java.util.concurrent.atomic.AtomicLong totalBytes = new java.util.concurrent.atomic.AtomicLong(0);
    public final java.util.concurrent.atomic.AtomicLong forwarded = new java.util.concurrent.atomic.AtomicLong(0);
    public final java.util.concurrent.atomic.AtomicLong dropped = new java.util.concurrent.atomic.AtomicLong(0);
    public final java.util.concurrent.atomic.AtomicLong tcpPackets = new java.util.concurrent.atomic.AtomicLong(0);
    public final java.util.concurrent.atomic.AtomicLong udpPackets = new java.util.concurrent.atomic.AtomicLong(0);

    private final Map<AppType, Long> appCounts = new ConcurrentHashMap<>();
    private final Map<String, AppType> detectedSnis = new ConcurrentHashMap<>();

    public void recordApp(AppType app, String sni) {
        appCounts.merge(app, 1L, Long::sum);
        if (sni != null && !sni.isEmpty()) {
            detectedSnis.put(sni, app);
        }
    }

    public Map<AppType, Long> getAppCounts() {
        return new HashMap<>(appCounts);
    }

    public Map<String, AppType> getDetectedSnis() {
        return new HashMap<>(detectedSnis);
    }
}
