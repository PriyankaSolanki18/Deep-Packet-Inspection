package com.dpi.model;

/**
 * Represents a raw packet as read from a PCAP file.
 * Contains the timestamp, original length, and raw bytes.
 */
public class RawPacket {
    private final long timestampSeconds;     // Seconds since epoch
    private final long timestampMicros;      // Microseconds component
    private final int originalLength;        // Original packet size on wire
    private final byte[] data;               // Captured packet data

    public RawPacket(long timestampSeconds, long timestampMicros, 
                     int originalLength, byte[] data) {
        this.timestampSeconds = timestampSeconds;
        this.timestampMicros = timestampMicros;
        this.originalLength = originalLength;
        this.data = data;
    }

    public long getTimestampSeconds() {
        return timestampSeconds;
    }

    public long getTimestampMicros() {
        return timestampMicros;
    }

    public int getOriginalLength() {
        return originalLength;
    }

    public byte[] getData() {
        return data;
    }

    public int getCapturedLength() {
        return data.length;
    }

    /**
     * Returns timestamp in milliseconds since epoch.
     */
    public long getTimestampMillis() {
        return timestampSeconds * 1000 + timestampMicros / 1000;
    }
}
