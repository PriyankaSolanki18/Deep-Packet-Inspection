package com.dpi;

import com.dpi.inspector.HTTPHostExtractor;
import com.dpi.inspector.SNIExtractor;
import com.dpi.model.*;
import com.dpi.parser.PacketParser;
import com.dpi.parser.PcapReader;
import com.dpi.parser.PcapWriter;
import com.dpi.rules.RuleManager;
import com.dpi.util.NetworkUtils;
import com.dpi.util.Statistics;

import java.util.HashMap;
import java.util.Map;

/**
 * Simple single-threaded DPI Engine.
 * Good for learning and small captures.
 * 
 * Usage: java -jar dpi-engine.jar input.pcap output.pcap [options]
 * 
 * Options:
 *   --block-app APP        Block an application (e.g., YouTube)
 *   --block-ip IP          Block a source IP
 *   --block-domain DOMAIN  Block domains containing pattern
 */
public class Main {
    
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }
        
        String inputFile = args[0];
        String outputFile = args[1];
        
        // Parse command line options
        RuleManager ruleManager = new RuleManager();
        parseOptions(args, ruleManager);
        
        try {
            processFile(inputFile, outputFile, ruleManager);
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
    
    private static void processFile(String inputFile, String outputFile, 
                                     RuleManager ruleManager) throws Exception {
        printBanner();
        System.out.println(ruleManager.getSummary());
        
        // Initialize components
        PacketParser parser = new PacketParser();
        SNIExtractor sniExtractor = new SNIExtractor();
        HTTPHostExtractor httpExtractor = new HTTPHostExtractor();
        Statistics stats = new Statistics();
        
        // Flow table: tracks connection state
        Map<FiveTuple, Flow> flows = new HashMap<>();
        
        System.out.println("[Reader] Processing packets...");
        
        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {
            
            reader.open(inputFile);
            writer.open(outputFile);
            
            RawPacket rawPacket;
            int packetNum = 0;
            
            while ((rawPacket = reader.readNextPacket()) != null) {
                packetNum++;
                
                // Parse the packet
                ParsedPacket parsed = parser.parse(rawPacket);
                if (parsed == null || !parsed.isValidIp()) {
                    continue;
                }
                
                // Update statistics
                stats.incrementTotalPackets();
                stats.addBytes(rawPacket.getCapturedLength());
                
                if (parsed.isValidTcp()) {
                    stats.incrementTcpPackets();
                } else if (parsed.isValidUdp()) {
                    stats.incrementUdpPackets();
                } else {
                    stats.incrementOtherPackets();
                }
                
                // Get 5-tuple
                FiveTuple tuple = parsed.toFiveTuple();
                if (tuple == null) {
                    continue;
                }
                
                // Get or create flow
                Flow flow = flows.computeIfAbsent(tuple.normalize(), Flow::new);
                flow.incrementPacketCount();
                flow.addBytes(rawPacket.getCapturedLength());
                
                // Classify packet
                classifyPacket(parsed, flow, sniExtractor, httpExtractor, stats);
                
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
                    stats.incrementDropped();
                } else {
                    stats.incrementForwarded();
                    writer.writePacket(rawPacket);
                }
                
                // Update app stats
                stats.incrementAppCount(flow.getAppType());
            }
        }
        
        System.out.printf("[Reader] Done reading %d packets%n", stats.getTotalPackets());
        System.out.println();
        System.out.println(stats.generateReport());
    }
    
    private static void classifyPacket(ParsedPacket parsed, Flow flow,
                                        SNIExtractor sniExtractor,
                                        HTTPHostExtractor httpExtractor,
                                        Statistics stats) {
        if (flow.isClassified()) {
            return;
        }
        
        byte[] payload = parsed.getPayload();
        if (payload == null || payload.length == 0) {
            return;
        }
        
        int dstPort = parsed.getDstPort();
        int srcPort = parsed.getSrcPort();
        
        // DNS
        if (NetworkUtils.isDnsPort(dstPort) || NetworkUtils.isDnsPort(srcPort)) {
            flow.setAppType(AppType.DNS);
            return;
        }
        
        // TLS/HTTPS
        if (NetworkUtils.isTlsPort(dstPort) || NetworkUtils.isTlsPort(srcPort)) {
            if (sniExtractor.isTLSClientHello(payload)) {
                sniExtractor.extract(payload).ifPresent(sni -> {
                    flow.setSni(sni);
                    stats.recordHostname(sni, flow.getAppType());
                });
            }
            if (!flow.isClassified()) {
                flow.setAppType(AppType.HTTPS);
            }
            return;
        }
        
        // HTTP
        if (NetworkUtils.isHttpPort(dstPort) || NetworkUtils.isHttpPort(srcPort)) {
            if (httpExtractor.isHTTPRequest(payload)) {
                httpExtractor.extract(payload).ifPresent(host -> {
                    flow.setHttpHost(host);
                    stats.recordHostname(host, flow.getAppType());
                });
            }
            if (!flow.isClassified()) {
                flow.setAppType(AppType.HTTP);
            }
        }
    }
    
    private static void parseOptions(String[] args, RuleManager ruleManager) {
        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            
            if (arg.equals("--block-app") && i + 1 < args.length) {
                String app = args[++i];
                ruleManager.blockApp(app);
                System.out.println("[Rules] Blocked app: " + app);
            } else if (arg.equals("--block-ip") && i + 1 < args.length) {
                String ip = args[++i];
                ruleManager.blockIp(ip);
                System.out.println("[Rules] Blocked IP: " + ip);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                String domain = args[++i];
                ruleManager.blockDomain(domain);
                System.out.println("[Rules] Blocked domain: " + domain);
            }
        }
        System.out.println();
    }
    
    private static void printBanner() {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Single-threaded)                ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
        System.out.println();
    }
    
    private static void printUsage() {
        System.out.println("Usage: java -jar dpi-engine.jar <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --block-app APP        Block an application (e.g., YouTube, Facebook)");
        System.out.println("  --block-ip IP          Block a source IP address");
        System.out.println("  --block-domain DOMAIN  Block domains containing pattern");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -jar dpi-engine.jar capture.pcap filtered.pcap");
        System.out.println("  java -jar dpi-engine.jar capture.pcap filtered.pcap --block-app YouTube");
        System.out.println("  java -jar dpi-engine.jar capture.pcap filtered.pcap --block-ip 192.168.1.50");
    }
}
