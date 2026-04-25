package com.dpi.core;

import com.dpi.model.Packet;
import com.dpi.parser.PcapWriter;
import com.dpi.util.Statistics;
import com.dpi.util.ThreadSafeQueue;

import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Output Writer thread.
 * Writes forwarded packets to the output PCAP file.
 */
public class OutputWriter {
    
    private final ThreadSafeQueue<Packet> inputQueue;
    private final Statistics statistics;
    
    private final AtomicBoolean running;
    private PcapWriter writer;
    private Thread thread;
    
    public OutputWriter(ThreadSafeQueue<Packet> inputQueue, Statistics statistics) {
        this.inputQueue = inputQueue;
        this.statistics = statistics;
        this.running = new AtomicBoolean(false);
    }
    
    /**
     * Starts the output writer thread.
     */
    public void start(String outputFile) throws IOException {
        writer = new PcapWriter();
        writer.open(outputFile);
        
        running.set(true);
        thread = new Thread(this::run, "OutputWriter");
        thread.start();
    }
    
    /**
     * Signals the output writer to stop.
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
        
        if (writer != null) {
            try {
                writer.close();
            } catch (IOException e) {
                System.err.println("Error closing output file: " + e.getMessage());
            }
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
                
                // Write packet to output file
                writer.writePacket(packet.getRawPacket());
                
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (IOException e) {
                System.err.println("Error writing packet: " + e.getMessage());
            }
        }
        
        // Flush remaining data
        try {
            writer.flush();
        } catch (IOException e) {
            System.err.println("Error flushing output: " + e.getMessage());
        }
    }
}
