package com.dpi.inspector;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts Server Name Indication (SNI) from TLS Client Hello messages.
 * 
 * TLS Client Hello Structure:
 * - Content Type: 0x16 (Handshake)
 * - Version: 2 bytes
 * - Length: 2 bytes
 * - Handshake Type: 0x01 (Client Hello)
 * - Handshake Length: 3 bytes
 * - Client Version: 2 bytes
 * - Random: 32 bytes
 * - Session ID: 1 byte length + data
 * - Cipher Suites: 2 bytes length + data
 * - Compression Methods: 1 byte length + data
 * - Extensions: 2 bytes length + extensions
 *   - SNI Extension (type 0x0000): Contains the hostname
 */
public class SNIExtractor {
    
    // TLS constants
    private static final int TLS_CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int TLS_HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int TLS_EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;
    
    // Minimum sizes
    private static final int MIN_TLS_RECORD_SIZE = 5;
    private static final int MIN_CLIENT_HELLO_SIZE = 42;
    
    /**
     * Extracts SNI from a TLS Client Hello payload.
     * 
     * @param payload The TCP payload bytes
     * @return Optional containing the SNI hostname, or empty if not found
     */
    public Optional<String> extract(byte[] payload) {
        if (payload == null || payload.length < MIN_TLS_RECORD_SIZE) {
            return Optional.empty();
        }
        
        try {
            return extractInternal(payload);
        } catch (Exception e) {
            // Malformed packet or not a TLS Client Hello
            return Optional.empty();
        }
    }
    
    private Optional<String> extractInternal(byte[] payload) {
        int offset = 0;
        
        // Check TLS record header
        // Byte 0: Content Type (must be 0x16 = Handshake)
        if ((payload[offset] & 0xFF) != TLS_CONTENT_TYPE_HANDSHAKE) {
            return Optional.empty();
        }
        
        // Bytes 1-2: Version (0x0301 = TLS 1.0, 0x0303 = TLS 1.2)
        // int version = readUint16(payload, offset + 1);
        
        // Bytes 3-4: Record length
        int recordLength = readUint16(payload, offset + 3);
        offset += 5;
        
        if (payload.length < offset + recordLength || recordLength < MIN_CLIENT_HELLO_SIZE) {
            return Optional.empty();
        }
        
        // Check Handshake header
        // Byte 0: Handshake Type (must be 0x01 = Client Hello)
        if ((payload[offset] & 0xFF) != TLS_HANDSHAKE_CLIENT_HELLO) {
            return Optional.empty();
        }
        
        // Bytes 1-3: Handshake length (24-bit)
        // int handshakeLength = readUint24(payload, offset + 1);
        offset += 4;
        
        // Client Hello body
        // Bytes 0-1: Client version
        offset += 2;
        
        // Bytes 2-33: Random (32 bytes)
        offset += 32;
        
        // Session ID
        int sessionIdLength = payload[offset] & 0xFF;
        offset += 1 + sessionIdLength;
        
        if (offset + 2 > payload.length) {
            return Optional.empty();
        }
        
        // Cipher Suites
        int cipherSuitesLength = readUint16(payload, offset);
        offset += 2 + cipherSuitesLength;
        
        if (offset + 1 > payload.length) {
            return Optional.empty();
        }
        
        // Compression Methods
        int compressionMethodsLength = payload[offset] & 0xFF;
        offset += 1 + compressionMethodsLength;
        
        if (offset + 2 > payload.length) {
            return Optional.empty();
        }
        
        // Extensions
        int extensionsLength = readUint16(payload, offset);
        offset += 2;
        
        int extensionsEnd = offset + extensionsLength;
        if (extensionsEnd > payload.length) {
            return Optional.empty();
        }
        
        // Search for SNI extension
        while (offset + 4 <= extensionsEnd) {
            int extensionType = readUint16(payload, offset);
            int extensionDataLength = readUint16(payload, offset + 2);
            offset += 4;
            
            if (offset + extensionDataLength > extensionsEnd) {
                break;
            }
            
            if (extensionType == TLS_EXTENSION_SNI) {
                return parseSNIExtension(payload, offset, extensionDataLength);
            }
            
            offset += extensionDataLength;
        }
        
        return Optional.empty();
    }
    
    /**
     * Parses the SNI extension data.
     * 
     * Structure:
     * - SNI List Length: 2 bytes
     * - For each entry:
     *   - Type: 1 byte (0x00 = hostname)
     *   - Length: 2 bytes
     *   - Value: hostname bytes
     */
    private Optional<String> parseSNIExtension(byte[] payload, int offset, int length) {
        if (length < 5) {
            return Optional.empty();
        }
        
        // SNI List Length
        int listLength = readUint16(payload, offset);
        offset += 2;
        
        int listEnd = offset + listLength;
        if (listEnd > payload.length) {
            return Optional.empty();
        }
        
        while (offset + 3 <= listEnd) {
            int nameType = payload[offset] & 0xFF;
            int nameLength = readUint16(payload, offset + 1);
            offset += 3;
            
            if (offset + nameLength > listEnd) {
                break;
            }
            
            if (nameType == SNI_TYPE_HOSTNAME && nameLength > 0) {
                String hostname = new String(payload, offset, nameLength, StandardCharsets.US_ASCII);
                return Optional.of(hostname.toLowerCase());
            }
            
            offset += nameLength;
        }
        
        return Optional.empty();
    }
    
    /**
     * Reads a 16-bit unsigned integer in big-endian order.
     */
    private int readUint16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }
    
    /**
     * Checks if the payload appears to be a TLS Client Hello.
     * Quick check without full parsing.
     */
    public boolean isTLSClientHello(byte[] payload) {
        if (payload == null || payload.length < MIN_TLS_RECORD_SIZE) {
            return false;
        }
        
        // Check Content Type = Handshake (0x16)
        if ((payload[0] & 0xFF) != TLS_CONTENT_TYPE_HANDSHAKE) {
            return false;
        }
        
        // Check Handshake Type = Client Hello (0x01)
        if (payload.length >= 6 && (payload[5] & 0xFF) != TLS_HANDSHAKE_CLIENT_HELLO) {
            return false;
        }
        
        return true;
    }
}
