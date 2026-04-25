package com.dpi.core;

import com.dpi.inspector.HTTPHostExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.*;
import com.dpi.rules.RuleManager;
import com.dpi.util.NetworkUtils;
import com.dpi.util.Statistics;
import com.dpi.util.ThreadSafeQueue;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Fast Path processing thread.
 * Performs actual DPI: flow tracking, classification, and rule enforcement.
 */
public class FastPath {
    
    private final String name;
    private final RuleManager ruleManager;
    private final Statistics statistics;
    private final ThreadSafeQueue<Packet> outputQueue;
    
    private final ThreadSafeQueue<Packet> inputQueue;
    private final ConcurrentHashMap<FiveTuple, Flow> flowTable;
    private final SNIExtractor sniExtractor;
    private final HTTPHostExtractor httpExtractor;
    
    private final AtomicBoolean running;
    private Thread thread;
    
    public FastPath(String name, RuleManager ruleManager, 
                    Statistics statistics, ThreadSafeQueue<Packet> outputQueue) {
        this.name = name;
        this.ruleManager = ruleManager;
        this.statistics = statistics;
        this.outputQueue = outputQueue;
        
        this.inputQueue = new ThreadSafeQueue<>(10000);
        this.flowTable = new ConcurrentHashMap<>();
        this.sniExtractor = new SNIExtractor();
        this.httpExtractor = new HTTPHostExtractor();
        
        this.running = new AtomicBoolean(false);
    }
    
    /**
     * Enqueues a packet for processing.
     */
    public void enqueue(Packet packet) throws InterruptedException {
        inputQueue.push(packet);
    }
    
    /**
     * Starts the fast path thread.
     */
    public void start() {
        running.set(true);
        thread = new Thread(this::run, name);
        thread.start();
    }
    
    /**
     * Signals the fast path to stop.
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
                
                processPacket(packet);
                statistics.incrementThreadStat(name + " processed");
                
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
    
    /**
     * Processes a single packet.
     */
    private void processPacket(Packet packet) throws InterruptedException {
        FiveTuple tuple = packet.getTuple();
        if (tuple == null) {
            return;
        }
        
        // Get or create flow
        Flow flow = flowTable.computeIfAbsent(tuple.normalize(), Flow::new);
        packet.setFlow(flow);
        
        // Update flow stats
        flow.incrementPacketCount();
        flow.addBytes(packet.getRawPacket().getCapturedLength());
        
        // Classify if not yet classified
        if (!flow.isClassified()) {
            classifyPacket(packet, flow);
        }
        
        // Check blocking rules
        if (!flow.isBlocked()) {
            boolean shouldBlock = ruleManager.isBlocked(
                tuple.getSrcIp(),
                flow.getAppType(),
                flow.getHostname()
            );
            
            if (shouldBlock) {
                flow.setBlocked(true);
            }
        }
        
        // Forward or drop
        if (flow.isBlocked()) {
            statistics.incrementDropped();
        } else {
            statistics.incrementForwarded();
            outputQueue.push(packet);
        }
        
        // Update app stats
        statistics.incrementAppCount(flow.getAppType());
    }
    
    /**
     * Attempts to classify the packet/flow.
     */
    private void classifyPacket(Packet packet, Flow flow) {
        ParsedPacket parsed = packet.getParsedPacket();
        byte[] payload = parsed.getPayload();
        
        if (payload == null || payload.length == 0) {
            return;
        }
        
        int dstPort = parsed.getDstPort();
        int srcPort = parsed.getSrcPort();
        
        // Check for DNS
        if (NetworkUtils.isDnsPort(dstPort) || NetworkUtils.isDnsPort(srcPort)) {
            flow.setAppType(AppType.DNS);
            return;
        }
        
        // Check for TLS (HTTPS)
        if (NetworkUtils.isTlsPort(dstPort) || NetworkUtils.isTlsPort(srcPort)) {
            if (sniExtractor.isTLSClientHello(payload)) {
                sniExtractor.extract(payload).ifPresent(sni -> {
                    flow.setSni(sni);
                    statistics.recordHostname(sni, flow.getAppType());
                });
            }
            
            if (!flow.isClassified()) {
                flow.setAppType(AppType.HTTPS);
            }
            return;
        }
        
        // Check for HTTP
        if (NetworkUtils.isHttpPort(dstPort) || NetworkUtils.isHttpPort(srcPort)) {
            if (httpExtractor.isHTTPRequest(payload)) {
                httpExtractor.extract(payload).ifPresent(host -> {
                    flow.setHttpHost(host);
                    statistics.recordHostname(host, flow.getAppType());
                });
            }
            
            if (!flow.isClassified()) {
                flow.setAppType(AppType.HTTP);
            }
        }
    }
    
    public String getName() {
        return name;
    }
    
    public int getQueueSize() {
        return inputQueue.size();
    }
    
    public int getFlowCount() {
        return flowTable.size();
    }
}
