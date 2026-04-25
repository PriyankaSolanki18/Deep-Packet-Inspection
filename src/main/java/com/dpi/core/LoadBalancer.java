package com.dpi.core;

import com.dpi.model.Packet;
import com.dpi.util.Statistics;
import com.dpi.util.ThreadSafeQueue;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Load Balancer thread.
 * Distributes packets to Fast Path threads using consistent hashing.
 */
public class LoadBalancer {
    
    private final String name;
    private final List<FastPath> fastPaths;
    private final Statistics statistics;
    
    private final ThreadSafeQueue<Packet> inputQueue;
    private final AtomicBoolean running;
    private Thread thread;
    
    public LoadBalancer(String name, List<FastPath> fastPaths, Statistics statistics) {
        this.name = name;
        this.fastPaths = fastPaths;
        this.statistics = statistics;
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.running = new AtomicBoolean(false);
    }
    
    /**
     * Enqueues a packet for processing.
     */
    public void enqueue(Packet packet) throws InterruptedException {
        inputQueue.push(packet);
    }
    
    /**
     * Starts the load balancer thread.
     */
    public void start() {
        running.set(true);
        thread = new Thread(this::run, name);
        thread.start();
    }
    
    /**
     * Signals the load balancer to stop.
     */
    public void stop() {
        running.set(false);
    }
    
    /**
     * Waits for the thread to complete.
     */
    public void join() throws InterruptedException {
        if (thread != null) {
            thread.join(5000);
        }
    }
    
    /**
     * Main processing loop.
     */
    private void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                Packet packet = inputQueue.tryPop(100, TimeUnit.MILLISECONDS);
                if (packet == null) {
                    continue;
                }
                
                // Hash to select fast path
                int fpIndex = packet.getTuple().consistentHash() % fastPaths.size();
                FastPath targetFP = fastPaths.get(fpIndex);
                
                // Forward to fast path
                targetFP.enqueue(packet);
                
                // Update stats
                statistics.incrementThreadStat(name + " dispatched");
                
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
    
    public String getName() {
        return name;
    }
    
    public int getQueueSize() {
        return inputQueue.size();
    }
}
