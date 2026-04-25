package com.dpi;

import com.dpi.core.DPIEngine;
import com.dpi.rules.RuleManager;

/**
 * Multi-threaded DPI Engine entry point.
 * Designed for high-performance processing of large captures.
 * 
 * Usage: java -cp dpi-engine.jar com.dpi.MainMultiThreaded input.pcap output.pcap [options]
 * 
 * Options:
 *   --lbs N                Number of load balancer threads (default: 2)
 *   --fps N                Number of fast paths per LB (default: 2)
 *   --block-app APP        Block an application
 *   --block-ip IP          Block a source IP
 *   --block-domain DOMAIN  Block domains containing pattern
 */
public class MainMultiThreaded {
    
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }
        
        String inputFile = args[0];
        String outputFile = args[1];
        
        // Parse thread configuration
        int numLBs = 2;
        int numFPs = 2;
        
        for (int i = 2; i < args.length; i++) {
            if (args[i].equals("--lbs") && i + 1 < args.length) {
                numLBs = Integer.parseInt(args[++i]);
            } else if (args[i].equals("--fps") && i + 1 < args.length) {
                numFPs = Integer.parseInt(args[++i]);
            }
        }
        
        // Create engine
        DPIEngine engine = new DPIEngine(numLBs, numFPs);
        
        // Parse blocking rules
        RuleManager ruleManager = engine.getRuleManager();
        parseBlockingRules(args, ruleManager);
        
        try {
            engine.process(inputFile, outputFile);
        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }
    
    private static void parseBlockingRules(String[] args, RuleManager ruleManager) {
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
    
    private static void printUsage() {
        System.out.println("Usage: java -cp dpi-engine.jar com.dpi.MainMultiThreaded <input.pcap> <output.pcap> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --lbs N                Number of load balancer threads (default: 2)");
        System.out.println("  --fps N                Number of fast paths per LB (default: 2)");
        System.out.println("  --block-app APP        Block an application (e.g., YouTube, Facebook)");
        System.out.println("  --block-ip IP          Block a source IP address");
        System.out.println("  --block-domain DOMAIN  Block domains containing pattern");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -cp dpi-engine.jar com.dpi.MainMultiThreaded capture.pcap filtered.pcap");
        System.out.println("  java -cp dpi-engine.jar com.dpi.MainMultiThreaded capture.pcap filtered.pcap --lbs 4 --fps 4");
        System.out.println("  java -cp dpi-engine.jar com.dpi.MainMultiThreaded capture.pcap filtered.pcap --block-app YouTube");
    }
}
