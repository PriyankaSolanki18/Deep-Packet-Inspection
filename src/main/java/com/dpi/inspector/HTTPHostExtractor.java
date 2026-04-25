package com.dpi.inspector;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts Host header from HTTP requests.
 * 
 * HTTP Request Format:
 * METHOD /path HTTP/1.1\r\n
 * Host: example.com\r\n
 * ...\r\n
 * \r\n
 */
public class HTTPHostExtractor {
    
    private static final byte[] HOST_HEADER = "Host:".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HOST_HEADER_LOWER = "host:".getBytes(StandardCharsets.US_ASCII);
    
    // HTTP methods that indicate an HTTP request
    private static final String[] HTTP_METHODS = {
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", 
        "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "
    };
    
    /**
     * Extracts the Host header value from an HTTP request.
     * 
     * @param payload The TCP payload bytes
     * @return Optional containing the host, or empty if not found
     */
    public Optional<String> extract(byte[] payload) {
        if (payload == null || payload.length < 16) {
            return Optional.empty();
        }
        
        // Check if it looks like an HTTP request
        if (!isHTTPRequest(payload)) {
            return Optional.empty();
        }
        
        try {
            return extractHostHeader(payload);
        } catch (Exception e) {
            return Optional.empty();
        }
    }
    
    /**
     * Checks if the payload starts with an HTTP method.
     */
    public boolean isHTTPRequest(byte[] payload) {
        if (payload == null || payload.length < 4) {
            return false;
        }
        
        String start = new String(payload, 0, Math.min(10, payload.length), 
                                  StandardCharsets.US_ASCII);
        
        for (String method : HTTP_METHODS) {
            if (start.startsWith(method)) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * Searches for and extracts the Host header value.
     */
    private Optional<String> extractHostHeader(byte[] payload) {
        // Convert to string for easier searching
        // Limit search to first 2KB to avoid performance issues
        int searchLen = Math.min(payload.length, 2048);
        
        // Find "Host:" header (case-insensitive)
        int hostStart = -1;
        for (int i = 0; i < searchLen - HOST_HEADER.length; i++) {
            if (matchesHeader(payload, i)) {
                hostStart = i + HOST_HEADER.length;
                break;
            }
        }
        
        if (hostStart < 0) {
            return Optional.empty();
        }
        
        // Skip whitespace
        while (hostStart < searchLen && 
               (payload[hostStart] == ' ' || payload[hostStart] == '\t')) {
            hostStart++;
        }
        
        // Find end of line (CRLF or LF)
        int hostEnd = hostStart;
        while (hostEnd < searchLen && 
               payload[hostEnd] != '\r' && payload[hostEnd] != '\n') {
            hostEnd++;
        }
        
        if (hostEnd <= hostStart) {
            return Optional.empty();
        }
        
        String host = new String(payload, hostStart, hostEnd - hostStart, 
                                 StandardCharsets.US_ASCII).trim();
        
        // Remove port if present
        int colonPos = host.lastIndexOf(':');
        if (colonPos > 0) {
            // Check if it's a port (all digits after colon)
            String afterColon = host.substring(colonPos + 1);
            if (afterColon.matches("\\d+")) {
                host = host.substring(0, colonPos);
            }
        }
        
        return host.isEmpty() ? Optional.empty() : Optional.of(host.toLowerCase());
    }
    
    /**
     * Checks if the payload at given offset matches "Host:" (case-insensitive).
     */
    private boolean matchesHeader(byte[] payload, int offset) {
        for (int i = 0; i < HOST_HEADER.length; i++) {
            byte b = payload[offset + i];
            if (b != HOST_HEADER[i] && b != HOST_HEADER_LOWER[i]) {
                // Case-insensitive comparison
                char c = (char) (b & 0xFF);
                char expected = (char) (HOST_HEADER[i] & 0xFF);
                if (Character.toLowerCase(c) != Character.toLowerCase(expected)) {
                    return false;
                }
            }
        }
        return true;
    }
}
