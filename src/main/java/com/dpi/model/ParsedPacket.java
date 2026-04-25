package com.dpi.model;

/**
 * Represents a parsed network packet with extracted protocol fields.
 * Contains information from Ethernet, IP, TCP/UDP headers.
 */
public class ParsedPacket {
    // Ethernet layer
    private String srcMac;
    private String dstMac;
    private int etherType;          // 0x0800 = IPv4, 0x86DD = IPv6

    // IP layer
    private String srcIp;
    private String dstIp;
    private int protocol;           // 6 = TCP, 17 = UDP
    private int ttl;
    private int ipHeaderLength;
    private int totalLength;
    private boolean validIp;

    // Transport layer
    private int srcPort;
    private int dstPort;
    private long sequenceNumber;
    private long ackNumber;
    private int tcpFlags;
    private int tcpHeaderLength;
    private boolean validTcp;
    private boolean validUdp;

    // Payload
    private byte[] payload;
    private int payloadOffset;
    private int payloadLength;

    // Constructors, getters, and setters
    public ParsedPacket() {
        this.validIp = false;
        this.validTcp = false;
        this.validUdp = false;
    }

    // Ethernet getters/setters
    public String getSrcMac() { return srcMac; }
    public void setSrcMac(String srcMac) { this.srcMac = srcMac; }
    public String getDstMac() { return dstMac; }
    public void setDstMac(String dstMac) { this.dstMac = dstMac; }
    public int getEtherType() { return etherType; }
    public void setEtherType(int etherType) { this.etherType = etherType; }

    // IP getters/setters
    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }
    public String getDstIp() { return dstIp; }
    public void setDstIp(String dstIp) { this.dstIp = dstIp; }
    public int getProtocol() { return protocol; }
    public void setProtocol(int protocol) { this.protocol = protocol; }
    public int getTtl() { return ttl; }
    public void setTtl(int ttl) { this.ttl = ttl; }
    public int getIpHeaderLength() { return ipHeaderLength; }
    public void setIpHeaderLength(int ipHeaderLength) { this.ipHeaderLength = ipHeaderLength; }
    public int getTotalLength() { return totalLength; }
    public void setTotalLength(int totalLength) { this.totalLength = totalLength; }
    public boolean isValidIp() { return validIp; }
    public void setValidIp(boolean validIp) { this.validIp = validIp; }

    // Transport getters/setters
    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }
    public int getDstPort() { return dstPort; }
    public void setDstPort(int dstPort) { this.dstPort = dstPort; }
    public long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(long sequenceNumber) { this.sequenceNumber = sequenceNumber; }
    public long getAckNumber() { return ackNumber; }
    public void setAckNumber(long ackNumber) { this.ackNumber = ackNumber; }
    public int getTcpFlags() { return tcpFlags; }
    public void setTcpFlags(int tcpFlags) { this.tcpFlags = tcpFlags; }
    public int getTcpHeaderLength() { return tcpHeaderLength; }
    public void setTcpHeaderLength(int tcpHeaderLength) { this.tcpHeaderLength = tcpHeaderLength; }
    public boolean isValidTcp() { return validTcp; }
    public void setValidTcp(boolean validTcp) { this.validTcp = validTcp; }
    public boolean isValidUdp() { return validUdp; }
    public void setValidUdp(boolean validUdp) { this.validUdp = validUdp; }

    // Payload getters/setters
    public byte[] getPayload() { return payload; }
    public void setPayload(byte[] payload) { this.payload = payload; }
    public int getPayloadOffset() { return payloadOffset; }
    public void setPayloadOffset(int payloadOffset) { this.payloadOffset = payloadOffset; }
    public int getPayloadLength() { return payloadLength; }
    public void setPayloadLength(int payloadLength) { this.payloadLength = payloadLength; }

    // TCP flag helpers
    public boolean isSyn() { return (tcpFlags & 0x02) != 0; }
    public boolean isAck() { return (tcpFlags & 0x10) != 0; }
    public boolean isFin() { return (tcpFlags & 0x01) != 0; }
    public boolean isRst() { return (tcpFlags & 0x04) != 0; }
    public boolean isPsh() { return (tcpFlags & 0x08) != 0; }

    /**
     * Creates a FiveTuple from this parsed packet.
     */
    public FiveTuple toFiveTuple() {
        if (!validIp) {
            return null;
        }
        return new FiveTuple(
            FiveTuple.parseIp(srcIp),
            FiveTuple.parseIp(dstIp),
            srcPort,
            dstPort,
            protocol
        );
    }
}
