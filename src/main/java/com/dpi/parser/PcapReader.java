package com.dpi.parser;

import com.dpi.model.RawPacket;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads network captures in PCAP format.
 * 
 * PCAP File Structure:
 * - Global Header (24 bytes): magic, version, snaplen, link type
 * - Packet Records: header (16 bytes) + data (variable)
 */
public class PcapReader implements Closeable {
    
    private static final int PCAP_MAGIC_NATIVE = 0xA1B2C3D4;     // Native byte order
    private static final int PCAP_MAGIC_SWAPPED = 0xD4C3B2A1;    // Swapped byte order
    private static final int PCAP_MAGIC_NSEC_NATIVE = 0xA1B23C4D;  // Nanosecond resolution
    private static final int PCAP_MAGIC_NSEC_SWAPPED = 0x4D3CB2A1;
    
    private static final int GLOBAL_HEADER_SIZE = 24;
    private static final int PACKET_HEADER_SIZE = 16;
    
    private DataInputStream input;
    private ByteOrder byteOrder;
    private boolean nanosecondResolution;
    private int snapLen;
    private int linkType;
    private boolean isOpen;
    
    public PcapReader() {
        this.isOpen = false;
    }
    
    /**
     * Opens a PCAP file for reading.
     * 
     * @param filename Path to the PCAP file
     * @throws IOException if file cannot be opened or is not a valid PCAP
     */
    public void open(String filename) throws IOException {
        FileInputStream fis = new FileInputStream(filename);
        BufferedInputStream bis = new BufferedInputStream(fis, 65536);
        this.input = new DataInputStream(bis);
        
        readGlobalHeader();
        this.isOpen = true;
    }
    
    /**
     * Reads and validates the PCAP global header.
     */
    private void readGlobalHeader() throws IOException {
        byte[] header = new byte[GLOBAL_HEADER_SIZE];
        input.readFully(header);
        
        // Read magic number to determine byte order
        int magic = ((header[0] & 0xFF) << 24) | ((header[1] & 0xFF) << 16) |
                    ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
        
        switch (magic) {
            case PCAP_MAGIC_NATIVE:
                byteOrder = ByteOrder.BIG_ENDIAN;
                nanosecondResolution = false;
                break;
            case PCAP_MAGIC_SWAPPED:
                byteOrder = ByteOrder.LITTLE_ENDIAN;
                nanosecondResolution = false;
                break;
            case PCAP_MAGIC_NSEC_NATIVE:
                byteOrder = ByteOrder.BIG_ENDIAN;
                nanosecondResolution = true;
                break;
            case PCAP_MAGIC_NSEC_SWAPPED:
                byteOrder = ByteOrder.LITTLE_ENDIAN;
                nanosecondResolution = false;
                break;
            default:
                throw new IOException(String.format(
                    "Invalid PCAP magic number: 0x%08X", magic));
        }
        
        ByteBuffer bb = ByteBuffer.wrap(header).order(byteOrder);
        bb.getInt();  // Skip magic (already read)
        
        int versionMajor = bb.getShort() & 0xFFFF;
        int versionMinor = bb.getShort() & 0xFFFF;
        bb.getInt();  // thiszone
        bb.getInt();  // sigfigs
        this.snapLen = bb.getInt();
        this.linkType = bb.getInt();
        
        if (versionMajor != 2 || versionMinor != 4) {
            System.err.printf("Warning: PCAP version %d.%d (expected 2.4)%n",
                versionMajor, versionMinor);
        }
        
        // Link type 1 = Ethernet (most common)
        if (linkType != 1) {
            System.err.printf("Warning: Link type %d (expected 1=Ethernet)%n", linkType);
        }
    }
    
    /**
     * Reads the next packet from the file.
     * 
     * @return RawPacket or null if end of file
     * @throws IOException on read error
     */
    public RawPacket readNextPacket() throws IOException {
        if (!isOpen) {
            throw new IllegalStateException("PCAP reader not open");
        }
        
        // Read packet header
        byte[] headerBytes = new byte[PACKET_HEADER_SIZE];
        try {
            input.readFully(headerBytes);
        } catch (EOFException e) {
            return null;  // End of file
        }
        
        ByteBuffer header = ByteBuffer.wrap(headerBytes).order(byteOrder);
        
        long tsSec = header.getInt() & 0xFFFFFFFFL;
        long tsUsec = header.getInt() & 0xFFFFFFFFL;
        int inclLen = header.getInt();
        int origLen = header.getInt();
        
        // Convert nanoseconds to microseconds if needed
        if (nanosecondResolution) {
            tsUsec = tsUsec / 1000;
        }
        
        // Sanity check
        if (inclLen < 0 || inclLen > snapLen || inclLen > 65535) {
            throw new IOException("Invalid packet length: " + inclLen);
        }
        
        // Read packet data
        byte[] data = new byte[inclLen];
        input.readFully(data);
        
        return new RawPacket(tsSec, tsUsec, origLen, data);
    }
    
    /**
     * Returns the snapshot length (max captured bytes per packet).
     */
    public int getSnapLen() {
        return snapLen;
    }
    
    /**
     * Returns the link type (1 = Ethernet).
     */
    public int getLinkType() {
        return linkType;
    }
    
    public boolean isOpen() {
        return isOpen;
    }
    
    @Override
    public void close() throws IOException {
        if (input != null) {
            input.close();
            input = null;
        }
        isOpen = false;
    }
}
