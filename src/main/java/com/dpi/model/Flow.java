package com.dpi.model;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Represents the state of a network flow/connection.
 * Tracks classification results and blocking status.
 */
public class Flow {
    private final FiveTuple tuple;
    private volatile String sni;
    private volatile String httpHost;
    private volatile AppType appType;
    private final AtomicBoolean blocked;
    private final AtomicBoolean classified;
    private final AtomicLong packetCount;
    private final AtomicLong byteCount;
    private final long startTime;

    public Flow(FiveTuple tuple) {
        this.tuple = tuple;
        this.appType = AppType.UNKNOWN;
        this.blocked = new AtomicBoolean(false);
        this.classified = new AtomicBoolean(false);
        this.packetCount = new AtomicLong(0);
        this.byteCount = new AtomicLong(0);
        this.startTime = System.currentTimeMillis();
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public String getSni() {
        return sni;
    }

    public void setSni(String sni) {
        this.sni = sni;
        if (sni != null && !sni.isEmpty()) {
            this.appType = AppType.fromSNI(sni);
            this.classified.set(true);
        }
    }

    public String getHttpHost() {
        return httpHost;
    }

    public void setHttpHost(String httpHost) {
        this.httpHost = httpHost;
        if (httpHost != null && !httpHost.isEmpty() && appType == AppType.UNKNOWN) {
            this.appType = AppType.fromSNI(httpHost);
            this.classified.set(true);
        }
    }

    public AppType getAppType() {
        return appType;
    }

    public void setAppType(AppType appType) {
        this.appType = appType;
        this.classified.set(true);
    }

    public boolean isBlocked() {
        return blocked.get();
    }

    public void setBlocked(boolean blocked) {
        this.blocked.set(blocked);
    }

    public boolean isClassified() {
        return classified.get();
    }

    public long getPacketCount() {
        return packetCount.get();
    }

    public void incrementPacketCount() {
        packetCount.incrementAndGet();
    }

    public long getByteCount() {
        return byteCount.get();
    }

    public void addBytes(long bytes) {
        byteCount.addAndGet(bytes);
    }

    public long getStartTime() {
        return startTime;
    }

    /**
     * Returns the effective hostname (SNI or HTTP Host).
     */
    public String getHostname() {
        if (sni != null && !sni.isEmpty()) {
            return sni;
        }
        return httpHost;
    }

    @Override
    public String toString() {
        return String.format("Flow[%s -> %s, packets=%d, bytes=%d, blocked=%s]",
            tuple, appType.getDisplayName(), packetCount.get(), byteCount.get(), blocked.get());
    }
}
