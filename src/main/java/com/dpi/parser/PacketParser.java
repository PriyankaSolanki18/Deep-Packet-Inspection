package com.dpi.parser;

import com.dpi.model.ParsedPacket;
import com.dpi.model.RawPacket;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Parses network protocol headers from raw packet bytes.
 * 
 * Supports:
 * - Ethernet II frames
 * - IPv4 packets
 * - TCP segments
 * - UDP datagrams
 */
public class PacketParser {
    
    // Ethernet constants
    private static final int ETHERNET_HEADER_SIZE = 14;
    private static final int ETHERTYPE_IPV4 = 0x0800;
    private static final int ETHERTYPE_IPV6 = 0x86DD;
    private static final int ETHERTYPE_VLAN = 0x8100;
    
    // IP constants
    private static final int IP_MIN_HEADER_SIZE = 20;
    private static final int IP_PROTOCOL_TCP = 6;
    private static final int IP_PROTOCOL_UDP = 17;
    
    // TCP constants
    private static final int TCP_MIN_HEADER_SIZE = 20;
    
    // UDP constants
    private static final int UDP_HEADER_SIZE = 8;
    
    /**
     * Parses a raw packet into structured fields.
     * 
     * @param raw The raw packet bytes
     * @return ParsedPacket with extracted fields, or null if unparseable
     */
    public ParsedPacket parse(RawPacket raw) {
        byte[] data = raw.getData();
        if (data == null || data.length < ETHERNET_HEADER_SIZE) {
            return null;
        }
        
        ParsedPacket parsed = new ParsedPacket();
        int offset = 0;
        
        // Parse Ethernet header
        offset = parseEthernet(data, offset, parsed);
        if (offset < 0) {
            return parsed;  // Return with what we have
        }
        
        // Only handle IPv4 for now
        if (parsed.getEtherType() != ETHERTYPE_IPV4) {
            return parsed;
        }
        
        // Parse IP header
        offset = parseIPv4(data, offset, parsed);
        if (offset < 0 || !parsed.isValidIp()) {
            return parsed;
        }
        
        // Parse transport layer
        if (parsed.getProtocol() == IP_PROTOCOL_TCP) {
            parseTCP(data, offset, parsed);
        } else if (parsed.getProtocol() == IP_PROTOCOL_UDP) {
            parseUDP(data, offset, parsed);
        }
        
        return parsed;
    }
    
    /**
     * Parses the Ethernet header.
     * 
     * @return New offset after header, or -1 on error
     */
    private int parseEthernet(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + ETHERNET_HEADER_SIZE) {
            return -1;
        }
        
        // Destination MAC (6 bytes)
        parsed.setDstMac(formatMac(data, offset));
        offset += 6;
        
        // Source MAC (6 bytes)
        parsed.setSrcMac(formatMac(data, offset));
        offset += 6;
        
        // EtherType (2 bytes, big-endian)
        int etherType = ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
        offset += 2;
        
        // Handle VLAN tagging (802.1Q)
        while (etherType == ETHERTYPE_VLAN && data.length >= offset + 4) {
            // Skip VLAN tag (4 bytes: 2 for tag, 2 for next ethertype)
            offset += 2;
            etherType = ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
            offset += 2;
        }
        
        parsed.setEtherType(etherType);
        return offset;
    }
    
    /**
     * Parses the IPv4 header.
     * 
     * @return New offset after header, or -1 on error
     */
    private int parseIPv4(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + IP_MIN_HEADER_SIZE) {
            return -1;
        }
        
        // Version and IHL (Internet Header Length)
        int versionIhl = data[offset] & 0xFF;
        int version = (versionIhl >> 4) & 0x0F;
        int ihl = (versionIhl & 0x0F) * 4;  // Header length in bytes
        
        if (version != 4 || ihl < IP_MIN_HEADER_SIZE) {
            return -1;
        }
        
        if (data.length < offset + ihl) {
            return -1;
        }
        
        parsed.setIpHeaderLength(ihl);
        
        // Total length (offset + 2)
        int totalLength = ((data[offset + 2] & 0xFF) << 8) | (data[offset + 3] & 0xFF);
        parsed.setTotalLength(totalLength);
        
        // TTL (offset + 8)
        parsed.setTtl(data[offset + 8] & 0xFF);
        
        // Protocol (offset + 9)
        parsed.setProtocol(data[offset + 9] & 0xFF);
        
        // Source IP (offset + 12, 4 bytes)
        parsed.setSrcIp(formatIp(data, offset + 12));
        
        // Destination IP (offset + 16, 4 bytes)
        parsed.setDstIp(formatIp(data, offset + 16));
        
        parsed.setValidIp(true);
        return offset + ihl;
    }
    
    /**
     * Parses the TCP header.
     */
    private void parseTCP(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + TCP_MIN_HEADER_SIZE) {
            return;
        }
        
        ByteBuffer bb = ByteBuffer.wrap(data, offset, data.length - offset)
            .order(ByteOrder.BIG_ENDIAN);
        
        // Source port (2 bytes)
        parsed.setSrcPort(bb.getShort() & 0xFFFF);
        
        // Destination port (2 bytes)
        parsed.setDstPort(bb.getShort() & 0xFFFF);
        
        // Sequence number (4 bytes)
        parsed.setSequenceNumber(bb.getInt() & 0xFFFFFFFFL);
        
        // Acknowledgment number (4 bytes)
        parsed.setAckNumber(bb.getInt() & 0xFFFFFFFFL);
        
        // Data offset and flags
        int dataOffsetAndFlags = bb.getShort() & 0xFFFF;
        int dataOffset = ((dataOffsetAndFlags >> 12) & 0x0F) * 4;
        int flags = dataOffsetAndFlags & 0x3F;
        
        parsed.setTcpHeaderLength(dataOffset);
        parsed.setTcpFlags(flags);
        
        if (dataOffset < TCP_MIN_HEADER_SIZE) {
            return;
        }
        
        // Calculate payload
        int payloadOffset = offset + dataOffset;
        int payloadLength = data.length - payloadOffset;
        
        if (payloadLength > 0) {
            byte[] payload = new byte[payloadLength];
            System.arraycopy(data, payloadOffset, payload, 0, payloadLength);
            parsed.setPayload(payload);
            parsed.setPayloadOffset(payloadOffset);
            parsed.setPayloadLength(payloadLength);
        } else {
            parsed.setPayload(new byte[0]);
            parsed.setPayloadLength(0);
        }
        
        parsed.setValidTcp(true);
    }
    
    /**
     * Parses the UDP header.
     */
    private void parseUDP(byte[] data, int offset, ParsedPacket parsed) {
        if (data.length < offset + UDP_HEADER_SIZE) {
            return;
        }
        
        ByteBuffer bb = ByteBuffer.wrap(data, offset, data.length - offset)
            .order(ByteOrder.BIG_ENDIAN);
        
        // Source port (2 bytes)
        parsed.setSrcPort(bb.getShort() & 0xFFFF);
        
        // Destination port (2 bytes)
        parsed.setDstPort(bb.getShort() & 0xFFFF);
        
        // Length (2 bytes)
        int udpLength = bb.getShort() & 0xFFFF;
        
        // Checksum (2 bytes) - skip
        bb.getShort();
        
        // Calculate payload
        int payloadOffset = offset + UDP_HEADER_SIZE;
        int payloadLength = Math.min(udpLength - UDP_HEADER_SIZE, data.length - payloadOffset);
        
        if (payloadLength > 0) {
            byte[] payload = new byte[payloadLength];
            System.arraycopy(data, payloadOffset, payload, 0, payloadLength);
            parsed.setPayload(payload);
            parsed.setPayloadOffset(payloadOffset);
            parsed.setPayloadLength(payloadLength);
        } else {
            parsed.setPayload(new byte[0]);
            parsed.setPayloadLength(0);
        }
        
        parsed.setValidUdp(true);
    }
    
    /**
     * Formats 6 bytes as a MAC address string.
     */
    private String formatMac(byte[] data, int offset) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
            data[offset] & 0xFF, data[offset + 1] & 0xFF,
            data[offset + 2] & 0xFF, data[offset + 3] & 0xFF,
            data[offset + 4] & 0xFF, data[offset + 5] & 0xFF);
    }
    
    /**
     * Formats 4 bytes as an IP address string.
     */
    private String formatIp(byte[] data, int offset) {
        return String.format("%d.%d.%d.%d",
            data[offset] & 0xFF, data[offset + 1] & 0xFF,
            data[offset + 2] & 0xFF, data[offset + 3] & 0xFF);
    }
}
