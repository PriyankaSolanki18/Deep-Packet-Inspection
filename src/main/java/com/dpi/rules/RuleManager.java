package com.dpi.rules;

import com.dpi.model.AppType;
import com.dpi.model.FiveTuple;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages blocking rules for the DPI engine.
 * 
 * Supports three types of blocking:
 * 1. IP-based: Block all traffic from specific source IPs
 * 2. App-based: Block specific application types (e.g., YouTube)
 * 3. Domain-based: Block domains matching patterns (substring match)
 */
public class RuleManager {
    
    private final Set<Long> blockedIps;           // Source IPs to block
    private final Set<AppType> blockedApps;        // App types to block
    private final Set<String> blockedDomains;      // Domain patterns to block
    
    public RuleManager() {
        this.blockedIps = ConcurrentHashMap.newKeySet();
        this.blockedApps = ConcurrentHashMap.newKeySet();
        this.blockedDomains = ConcurrentHashMap.newKeySet();
    }
    
    /**
     * Adds an IP address to the block list.
     * 
     * @param ip IP address as dotted-decimal string
     */
    public void blockIp(String ip) {
        try {
            long ipValue = FiveTuple.parseIp(ip);
            blockedIps.add(ipValue);
        } catch (IllegalArgumentException e) {
            System.err.println("Invalid IP address: " + ip);
        }
    }
    
    /**
     * Adds an IP address to the block list.
     * 
     * @param ip IP address as 32-bit value
     */
    public void blockIp(long ip) {
        blockedIps.add(ip & 0xFFFFFFFFL);
    }
    
    /**
     * Adds an application type to the block list.
     * 
     * @param app Application type to block
     */
    public void blockApp(AppType app) {
        if (app != null && app != AppType.UNKNOWN) {
            blockedApps.add(app);
        }
    }
    
    /**
     * Adds an application type to the block list by name.
     * 
     * @param appName Application name (case-insensitive)
     */
    public void blockApp(String appName) {
        try {
            AppType app = AppType.valueOf(appName.toUpperCase());
            blockApp(app);
        } catch (IllegalArgumentException e) {
            System.err.println("Unknown application: " + appName);
        }
    }
    
    /**
     * Adds a domain pattern to the block list.
     * Uses substring matching (e.g., "facebook" matches "www.facebook.com")
     * 
     * @param domain Domain pattern to block
     */
    public void blockDomain(String domain) {
        if (domain != null && !domain.isEmpty()) {
            blockedDomains.add(domain.toLowerCase());
        }
    }
    
    /**
     * Checks if traffic should be blocked based on all rules.
     * 
     * @param srcIp Source IP address
     * @param app Detected application type
     * @param hostname Detected hostname (SNI or HTTP Host)
     * @return true if traffic should be blocked
     */
    public boolean isBlocked(long srcIp, AppType app, String hostname) {
        // Check IP block list
        if (blockedIps.contains(srcIp & 0xFFFFFFFFL)) {
            return true;
        }
        
        // Check app block list
        if (app != null && blockedApps.contains(app)) {
            return true;
        }
        
        // Check domain block list (substring match)
        if (hostname != null && !hostname.isEmpty()) {
            String lowerHostname = hostname.toLowerCase();
            for (String pattern : blockedDomains) {
                if (lowerHostname.contains(pattern)) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    /**
     * Removes an IP from the block list.
     */
    public void unblockIp(String ip) {
        try {
            blockedIps.remove(FiveTuple.parseIp(ip));
        } catch (IllegalArgumentException e) {
            // Ignore
        }
    }
    
    /**
     * Removes an app from the block list.
     */
    public void unblockApp(AppType app) {
        blockedApps.remove(app);
    }
    
    /**
     * Removes a domain from the block list.
     */
    public void unblockDomain(String domain) {
        blockedDomains.remove(domain.toLowerCase());
    }
    
    /**
     * Clears all blocking rules.
     */
    public void clearAll() {
        blockedIps.clear();
        blockedApps.clear();
        blockedDomains.clear();
    }
    
    /**
     * Returns a summary of current rules.
     */
    public String getSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("Blocking Rules:\n");
        
        if (!blockedIps.isEmpty()) {
            sb.append("  IPs: ");
            for (Long ip : blockedIps) {
                sb.append(FiveTuple.ipToString(ip)).append(", ");
            }
            sb.setLength(sb.length() - 2);
            sb.append("\n");
        }
        
        if (!blockedApps.isEmpty()) {
            sb.append("  Apps: ");
            for (AppType app : blockedApps) {
                sb.append(app.getDisplayName()).append(", ");
            }
            sb.setLength(sb.length() - 2);
            sb.append("\n");
        }
        
        if (!blockedDomains.isEmpty()) {
            sb.append("  Domains: ");
            for (String domain : blockedDomains) {
                sb.append(domain).append(", ");
            }
            sb.setLength(sb.length() - 2);
            sb.append("\n");
        }
        
        if (blockedIps.isEmpty() && blockedApps.isEmpty() && blockedDomains.isEmpty()) {
            sb.append("  (none)\n");
        }
        
        return sb.toString();
    }
    
    public Set<Long> getBlockedIps() {
        return Collections.unmodifiableSet(blockedIps);
    }
    
    public Set<AppType> getBlockedApps() {
        return Collections.unmodifiableSet(blockedApps);
    }
    
    public Set<String> getBlockedDomains() {
        return Collections.unmodifiableSet(blockedDomains);
    }
}
