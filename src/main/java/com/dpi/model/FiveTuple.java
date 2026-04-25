package com.dpi.model;

import java.util.Objects;

/**
 * Represents a network connection's unique identifier.
 * A 5-tuple uniquely identifies a connection/flow in the network.
 * 
 * The five values are:
 * 1. Source IP address
 * 2. Destination IP address
 * 3. Source port
 * 4. Destination port
 * 5. Protocol (TCP=6, UDP=17)
 */
public class FiveTuple {
    private final long srcIp;      // 32-bit IP stored as long to avoid sign issues
    private final long dstIp;
    private final int srcPort;     // 16-bit port (0-65535)
    private final int dstPort;
    private final int protocol;    // 8-bit protocol number

    public FiveTuple(long srcIp, long dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp & 0xFFFFFFFFL;  // Ensure unsigned
        this.dstIp = dstIp & 0xFFFFFFFFL;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    public long getSrcIp() {
        return srcIp;
    }

    public long getDstIp() {
        return dstIp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public int getProtocol() {
        return protocol;
    }

    /**
     * Returns a normalized version where smaller IP/port comes first.
     * This ensures both directions of a connection map to the same flow.
     */
    public FiveTuple normalize() {
        if (srcIp < dstIp || (srcIp == dstIp && srcPort < dstPort)) {
            return this;
        }
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /**
     * Computes a hash suitable for load balancing.
     * Ensures packets of the same flow always go to the same thread.
     */
    public int consistentHash() {
        // Use normalized tuple to ensure bidirectional flows hash the same
        FiveTuple normalized = normalize();
        int hash = 17;
        hash = 31 * hash + Long.hashCode(normalized.srcIp);
        hash = 31 * hash + Long.hashCode(normalized.dstIp);
        hash = 31 * hash + normalized.srcPort;
        hash = 31 * hash + normalized.dstPort;
        hash = 31 * hash + normalized.protocol;
        return Math.abs(hash);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FiveTuple that = (FiveTuple) o;
        return srcIp == that.srcIp &&
               dstIp == that.dstIp &&
               srcPort == that.srcPort &&
               dstPort == that.dstPort &&
               protocol == that.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    @Override
    public String toString() {
        return String.format("%s:%d -> %s:%d [%s]",
            ipToString(srcIp), srcPort,
            ipToString(dstIp), dstPort,
            protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : String.valueOf(protocol));
    }

    /**
     * Converts a 32-bit IP address to dotted-decimal notation.
     */
    public static String ipToString(long ip) {
        return String.format("%d.%d.%d.%d",
            (ip >> 24) & 0xFF,
            (ip >> 16) & 0xFF,
            (ip >> 8) & 0xFF,
            ip & 0xFF);
    }

    /**
     * Parses a dotted-decimal IP string to a 32-bit value.
     */
    public static long parseIp(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IP: " + ip);
        }
        long result = 0;
        for (String part : parts) {
            result = (result << 8) | (Integer.parseInt(part) & 0xFF);
        }
        return result;
    }
}
