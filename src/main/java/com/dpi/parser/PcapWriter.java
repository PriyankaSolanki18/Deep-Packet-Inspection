package com.dpi.parser;

import com.dpi.model.RawPacket;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Writes network captures in PCAP format.
 */
public class PcapWriter implements Closeable {
    
    private static final int PCAP_MAGIC = 0xA1B2C3D4;
    private static final int GLOBAL_HEADER_SIZE = 24;
    private static final int PACKET_HEADER_SIZE = 16;
    
    private DataOutputStream output;
    private boolean isOpen;
    private long packetsWritten;
    private long bytesWritten;
    
    public PcapWriter() {
        this.isOpen = false;
        this.packetsWritten = 0;
        this.bytesWritten = 0;
    }
    
    /**
     * Opens a PCAP file for writing.
     * 
     * @param filename Path to the output PCAP file
     * @throws IOException if file cannot be created
     */
    public void open(String filename) throws IOException {
        open(filename, 65535, 1);  // Default: max snaplen, Ethernet
    }
    
    /**
     * Opens a PCAP file with custom parameters.
     * 
     * @param filename Path to the output PCAP file
     * @param snapLen Maximum bytes to capture per packet
     * @param linkType Link layer type (1 = Ethernet)
     */
    public void open(String filename, int snapLen, int linkType) throws IOException {
        FileOutputStream fos = new FileOutputStream(filename);
        BufferedOutputStream bos = new BufferedOutputStream(fos, 65536);
        this.output = new DataOutputStream(bos);
        
        writeGlobalHeader(snapLen, linkType);
        this.isOpen = true;
    }
    
    /**
     * Writes the PCAP global header.
     */
    private void writeGlobalHeader(int snapLen, int linkType) throws IOException {
        ByteBuffer header = ByteBuffer.allocate(GLOBAL_HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN);
        
        header.putInt(PCAP_MAGIC);      // Magic number
        header.putShort((short) 2);     // Version major
        header.putShort((short) 4);     // Version minor
        header.putInt(0);               // Timezone (GMT)
        header.putInt(0);               // Timestamp accuracy
        header.putInt(snapLen);         // Snapshot length
        header.putInt(linkType);        // Link type
        
        output.write(header.array());
    }
    
    /**
     * Writes a packet to the file.
     * 
     * @param packet The raw packet to write
     */
    public void writePacket(RawPacket packet) throws IOException {
        if (!isOpen) {
            throw new IllegalStateException("PCAP writer not open");
        }
        
        byte[] data = packet.getData();
        int inclLen = data.length;
        int origLen = packet.getOriginalLength();
        
        // Write packet header
        ByteBuffer header = ByteBuffer.allocate(PACKET_HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN);
        
        header.putInt((int) packet.getTimestampSeconds());
        header.putInt((int) packet.getTimestampMicros());
        header.putInt(inclLen);
        header.putInt(origLen);
        
        output.write(header.array());
        output.write(data);
        
        packetsWritten++;
        bytesWritten += inclLen;
    }
    
    /**
     * Flushes any buffered data to disk.
     */
    public void flush() throws IOException {
        if (output != null) {
            output.flush();
        }
    }
    
    public long getPacketsWritten() {
        return packetsWritten;
    }
    
    public long getBytesWritten() {
        return bytesWritten;
    }
    
    public boolean isOpen() {
        return isOpen;
    }
    
    @Override
    public void close() throws IOException {
        if (output != null) {
            output.flush();
            output.close();
            output = null;
        }
        isOpen = false;
    }
}
