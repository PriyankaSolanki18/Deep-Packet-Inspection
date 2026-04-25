package com.dpi.model;

/**
 * Wrapper class that bundles raw packet data with parsed information
 * and the associated flow. Used in the processing pipeline.
 */
public class Packet {
    private final RawPacket rawPacket;
    private final ParsedPacket parsedPacket;
    private final FiveTuple tuple;
    private final int sequenceNumber;   // For ordering in multi-threaded processing
    private volatile Flow flow;

    public Packet(RawPacket rawPacket, ParsedPacket parsedPacket, int sequenceNumber) {
        this.rawPacket = rawPacket;
        this.parsedPacket = parsedPacket;
        this.tuple = parsedPacket.toFiveTuple();
        this.sequenceNumber = sequenceNumber;
    }

    public RawPacket getRawPacket() {
        return rawPacket;
    }

    public ParsedPacket getParsedPacket() {
        return parsedPacket;
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public int getSequenceNumber() {
        return sequenceNumber;
    }

    public Flow getFlow() {
        return flow;
    }

    public void setFlow(Flow flow) {
        this.flow = flow;
    }

    /**
     * Returns the payload bytes from the parsed packet.
     */
    public byte[] getPayload() {
        return parsedPacket.getPayload();
    }

    /**
     * Returns the payload length.
     */
    public int getPayloadLength() {
        return parsedPacket.getPayloadLength();
    }

    public boolean hasTcp() {
        return parsedPacket.isValidTcp();
    }

    public boolean hasUdp() {
        return parsedPacket.isValidUdp();
    }
}
