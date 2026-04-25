package com.dpi.util;

import com.dpi.model.AppType;

import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tracks statistics for DPI processing.
 * Thread-safe for concurrent updates.
 */
public class Statistics {
    
    // Packet counts
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicLong tcpPackets = new AtomicLong(0);
    private final AtomicLong udpPackets = new AtomicLong(0);
    private final AtomicLong otherPackets = new AtomicLong(0);
    
    // Processing results
    private final AtomicLong forwarded = new AtomicLong(0);
    private final AtomicLong dropped = new AtomicLong(0);
    
    // Application breakdown
    private final Map<AppType, AtomicLong> appCounts = new ConcurrentHashMap<>();
    
    // Detected hostnames
    private final Map<String, AppType> detectedHostnames = new ConcurrentHashMap<>();
    
    // Thread statistics (for multi-threaded version)
    private final Map<String, AtomicLong> threadStats = new ConcurrentHashMap<>();
    
    // Timing
    private final long startTime = System.currentTimeMillis();
    
    public Statistics() {
        // Initialize app counts
        for (AppType app : AppType.values()) {
            appCounts.put(app, new AtomicLong(0));
        }
    }
    
    public void incrementTotalPackets() {
        totalPackets.incrementAndGet();
    }
    
    public void addBytes(long bytes) {
        totalBytes.addAndGet(bytes);
    }
    
    public void incrementTcpPackets() {
        tcpPackets.incrementAndGet();
    }
    
    public void incrementUdpPackets() {
        udpPackets.incrementAndGet();
    }
    
    public void incrementOtherPackets() {
        otherPackets.incrementAndGet();
    }
    
    public void incrementForwarded() {
        forwarded.incrementAndGet();
    }
    
    public void incrementDropped() {
        dropped.incrementAndGet();
    }
    
    public void incrementAppCount(AppType app) {
        if (app != null) {
            appCounts.computeIfAbsent(app, k -> new AtomicLong(0)).incrementAndGet();
        }
    }
    
    public void recordHostname(String hostname, AppType app) {
        if (hostname != null && !hostname.isEmpty()) {
            detectedHostnames.put(hostname, app != null ? app : AppType.UNKNOWN);
        }
    }
    
    public void incrementThreadStat(String threadName) {
        threadStats.computeIfAbsent(threadName, k -> new AtomicLong(0)).incrementAndGet();
    }
    
    // Getters
    public long getTotalPackets() { return totalPackets.get(); }
    public long getTotalBytes() { return totalBytes.get(); }
    public long getTcpPackets() { return tcpPackets.get(); }
    public long getUdpPackets() { return udpPackets.get(); }
    public long getOtherPackets() { return otherPackets.get(); }
    public long getForwarded() { return forwarded.get(); }
    public long getDropped() { return dropped.get(); }
    
    public Map<AppType, Long> getAppCounts() {
        Map<AppType, Long> result = new EnumMap<>(AppType.class);
        for (Map.Entry<AppType, AtomicLong> entry : appCounts.entrySet()) {
            long count = entry.getValue().get();
            if (count > 0) {
                result.put(entry.getKey(), count);
            }
        }
        return result;
    }
    
    public Map<String, AppType> getDetectedHostnames() {
        return new ConcurrentHashMap<>(detectedHostnames);
    }
    
    public Map<String, Long> getThreadStats() {
        Map<String, Long> result = new ConcurrentHashMap<>();
        for (Map.Entry<String, AtomicLong> entry : threadStats.entrySet()) {
            result.put(entry.getKey(), entry.getValue().get());
        }
        return result;
    }
    
    public long getElapsedMillis() {
        return System.currentTimeMillis() - startTime;
    }
    
    /**
     * Generates a formatted report.
     */
    public String generateReport() {
        StringBuilder sb = new StringBuilder();
        String line = "═".repeat(64);
        
        sb.append("╔").append(line).append("╗\n");
        sb.append("║                      PROCESSING REPORT                        ║\n");
        sb.append("╠").append(line).append("╣\n");
        
        sb.append(String.format("║ Total Packets:        %10d                              ║\n", totalPackets.get()));
        sb.append(String.format("║ Total Bytes:          %10d                              ║\n", totalBytes.get()));
        sb.append(String.format("║ TCP Packets:          %10d                              ║\n", tcpPackets.get()));
        sb.append(String.format("║ UDP Packets:          %10d                              ║\n", udpPackets.get()));
        
        sb.append("╠").append(line).append("╣\n");
        sb.append(String.format("║ Forwarded:            %10d                              ║\n", forwarded.get()));
        sb.append(String.format("║ Dropped:              %10d                              ║\n", dropped.get()));
        
        // Thread stats
        if (!threadStats.isEmpty()) {
            sb.append("╠").append(line).append("╣\n");
            sb.append("║ THREAD STATISTICS                                             ║\n");
            for (Map.Entry<String, AtomicLong> entry : threadStats.entrySet()) {
                sb.append(String.format("║   %-20s %10d                              ║\n",
                    entry.getKey() + ":", entry.getValue().get()));
            }
        }
        
        // Application breakdown
        sb.append("╠").append(line).append("╣\n");
        sb.append("║                   APPLICATION BREAKDOWN                       ║\n");
        sb.append("╠").append(line).append("╣\n");
        
        Map<AppType, Long> apps = getAppCounts();
        long total = totalPackets.get();
        
        apps.entrySet().stream()
            .sorted((a, b) -> Long.compare(b.getValue(), a.getValue()))
            .forEach(entry -> {
                double pct = total > 0 ? (entry.getValue() * 100.0 / total) : 0;
                int barLen = (int) (pct / 5);
                String bar = "#".repeat(Math.min(barLen, 10));
                sb.append(String.format("║ %-12s %6d %5.1f%% %-10s                       ║\n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, bar));
            });
        
        sb.append("╚").append(line).append("╝\n");
        
        // Detected hostnames
        if (!detectedHostnames.isEmpty()) {
            sb.append("\n[Detected Domains/SNIs]\n");
            detectedHostnames.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .limit(20)
                .forEach(entry -> {
                    sb.append(String.format("  - %s -> %s\n",
                        entry.getKey(), entry.getValue().getDisplayName()));
                });
            if (detectedHostnames.size() > 20) {
                sb.append(String.format("  ... and %d more\n", detectedHostnames.size() - 20));
            }
        }
        
        return sb.toString();
    }
}
