package com.packetanalyzer;

import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class LoadBalancer implements Runnable {
    private final int id;
    private final List<FastPath> fps;
    private final BlockingQueue<Packet> inputQueue = new LinkedBlockingQueue<>(10000);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong dispatched = new AtomicLong(0);

    public LoadBalancer(int id, List<FastPath> fps) {
        this.id = id;
        this.fps = fps;
    }

    public void start() {
        running.set(true);
        new Thread(this, "LB-" + id).start();
    }

    public void stop() {
        running.set(false);
    }

    public BlockingQueue<Packet> getQueue() {
        return inputQueue;
    }
    
    public long getDispatched() {
        return dispatched.get();
    }

    @Override
    public void run() {
        try {
            while (running.get() || !inputQueue.isEmpty()) {
                Packet pkt = inputQueue.poll(100, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (pkt == null) continue;

                // Hash to select FP
                int hash = Math.abs(pkt.tuple.hashCode());
                int fpIdx = hash % fps.size();

                fps.get(fpIdx).getQueue().put(pkt);
                dispatched.incrementAndGet();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
