package com.dpi.core;

import com.dpi.inspector.HTTPHostExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.*;
import com.dpi.parser.PacketParser;
import com.dpi.parser.PcapReader;
import com.dpi.parser.PcapWriter;
import com.dpi.rules.RuleManager;
import com.dpi.util.Statistics;
import com.dpi.util.ThreadSafeQueue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Main DPI Engine orchestrator.
 * Coordinates all processing threads and manages packet flow.
 * 
 * Architecture:
 * Reader -> Load Balancers -> Fast Paths -> Output Writer
 */
public class DPIEngine {
    
    private final int numLoadBalancers;
    private final int numFastPathsPerLB;
    
    private final RuleManager ruleManager;
    private final Statistics statistics;
    private final PacketParser packetParser;
    
    private final List<LoadBalancer> loadBalancers;
    private final List<FastPath> fastPaths;
    private OutputWriter outputWriter;
    
    private final ThreadSafeQueue<Packet> outputQueue;
    
    private final AtomicBoolean running;
    private final AtomicInteger packetSequence;
    
    /**
     * Creates a DPI engine with default thread configuration.
     */
    public DPIEngine() {
        this(2, 2);  // 2 LBs, 2 FPs per LB = 4 FP threads total
    }
    
    /**
     * Creates a DPI engine with custom thread configuration.
     * 
     * @param numLoadBalancers Number of load balancer threads
     * @param numFastPathsPerLB Number of fast path threads per load balancer
     */
    public DPIEngine(int numLoadBalancers, int numFastPathsPerLB) {
        this.numLoadBalancers = numLoadBalancers;
        this.numFastPathsPerLB = numFastPathsPerLB;
        
        this.ruleManager = new RuleManager();
        this.statistics = new Statistics();
        this.packetParser = new PacketParser();
        
        this.loadBalancers = new ArrayList<>();
        this.fastPaths = new ArrayList<>();
        
        this.outputQueue = new ThreadSafeQueue<>(10000);
        
        this.running = new AtomicBoolean(false);
        this.packetSequence = new AtomicInteger(0);
    }
    
    /**
     * Processes a PCAP file.
     * 
     * @param inputFile Path to input PCAP file
     * @param outputFile Path to output PCAP file (filtered traffic)
     */
    public void process(String inputFile, String outputFile) throws Exception {
        printBanner();
        
        System.out.println(ruleManager.getSummary());
        
        // Initialize components
        initializeThreads();
        
        // Start threads
        startThreads(outputFile);
        
        // Process input file
        processInputFile(inputFile);
        
        // Shutdown
        shutdown();
        
        // Print report
        System.out.println(statistics.generateReport());
    }
    
    /**
     * Initializes load balancer and fast path threads.
     */
    private void initializeThreads() {
        int fpIndex = 0;
        
        for (int lb = 0; lb < numLoadBalancers; lb++) {
            List<FastPath> lbFastPaths = new ArrayList<>();
            
            for (int fp = 0; fp < numFastPathsPerLB; fp++) {
                FastPath fastPath = new FastPath(
                    "FP" + fpIndex,
                    ruleManager,
                    statistics,
                    outputQueue
                );
                lbFastPaths.add(fastPath);
                fastPaths.add(fastPath);
                fpIndex++;
            }
            
            LoadBalancer loadBalancer = new LoadBalancer(
                "LB" + lb,
                lbFastPaths,
                statistics
            );
            loadBalancers.add(loadBalancer);
        }
        
        outputWriter = new OutputWriter(outputQueue, statistics);
    }
    
    /**
     * Starts all processing threads.
     */
    private void startThreads(String outputFile) throws IOException {
        running.set(true);
        
        // Start output writer
        outputWriter.start(outputFile);
        
        // Start fast paths
        for (FastPath fp : fastPaths) {
            fp.start();
        }
        
        // Start load balancers
        for (LoadBalancer lb : loadBalancers) {
            lb.start();
        }
    }
    
    /**
     * Reads and distributes packets from the input file.
     */
    private void processInputFile(String inputFile) throws Exception {
        System.out.println("[Reader] Processing packets...");
        
        try (PcapReader reader = new PcapReader()) {
            reader.open(inputFile);
            
            RawPacket rawPacket;
            while ((rawPacket = reader.readNextPacket()) != null) {
                // Parse the packet
                ParsedPacket parsed = packetParser.parse(rawPacket);
                if (parsed == null || !parsed.isValidIp()) {
                    continue;
                }
                
                // Create packet wrapper
                Packet packet = new Packet(rawPacket, parsed, packetSequence.incrementAndGet());
                
                // Update statistics
                statistics.incrementTotalPackets();
                statistics.addBytes(rawPacket.getCapturedLength());
                
                if (parsed.isValidTcp()) {
                    statistics.incrementTcpPackets();
                } else if (parsed.isValidUdp()) {
                    statistics.incrementUdpPackets();
                } else {
                    statistics.incrementOtherPackets();
                }
                
                // Dispatch to appropriate load balancer
                if (packet.getTuple() != null) {
                    int lbIndex = packet.getTuple().consistentHash() % numLoadBalancers;
                    loadBalancers.get(lbIndex).enqueue(packet);
                }
            }
        }
        
        System.out.printf("[Reader] Done reading %d packets%n", statistics.getTotalPackets());
    }
    
    /**
     * Gracefully shuts down all threads.
     */
    private void shutdown() throws InterruptedException {
        // Signal load balancers to stop
        for (LoadBalancer lb : loadBalancers) {
            lb.stop();
        }
        
        // Wait for load balancers
        for (LoadBalancer lb : loadBalancers) {
            lb.join();
        }
        
        // Signal fast paths to stop
        for (FastPath fp : fastPaths) {
            fp.stop();
        }
        
        // Wait for fast paths
        for (FastPath fp : fastPaths) {
            fp.join();
        }
        
        // Signal output writer to stop
        outputWriter.stop();
        outputWriter.join();
        
        running.set(false);
    }
    
    /**
     * Returns the rule manager for configuring blocking rules.
     */
    public RuleManager getRuleManager() {
        return ruleManager;
    }
    
    /**
     * Returns the statistics tracker.
     */
    public Statistics getStatistics() {
        return statistics;
    }
    
    private void printBanner() {
        int totalFPs = numLoadBalancers * numFastPathsPerLB;
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                 ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d        ║%n",
            numLoadBalancers, numFastPathsPerLB, totalFPs);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
    }
}
