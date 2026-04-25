package com.dpi.util;

/**
 * Utility methods for network operations.
 */
public class NetworkUtils {
    
    private NetworkUtils() {} // Utility class
    
    /**
     * Converts a byte array to a hex string.
     */
    public static String bytesToHex(byte[] bytes) {
        return bytesToHex(bytes, 0, bytes.length);
    }
    
    /**
     * Converts a portion of a byte array to a hex string.
     */
    public static String bytesToHex(byte[] bytes, int offset, int length) {
        StringBuilder sb = new StringBuilder(length * 2);
        for (int i = offset; i < offset + length && i < bytes.length; i++) {
            sb.append(String.format("%02x", bytes[i] & 0xFF));
        }
        return sb.toString();
    }
    
    /**
     * Formats bytes with spaces between each pair.
     */
    public static String formatHexDump(byte[] bytes, int offset, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = offset; i < offset + length && i < bytes.length; i++) {
            if (i > offset) sb.append(" ");
            sb.append(String.format("%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }
    
    /**
     * Returns a readable description of a TCP port.
     */
    public static String getPortDescription(int port) {
        return switch (port) {
            case 20 -> "FTP Data";
            case 21 -> "FTP Control";
            case 22 -> "SSH";
            case 23 -> "Telnet";
            case 25 -> "SMTP";
            case 53 -> "DNS";
            case 80 -> "HTTP";
            case 110 -> "POP3";
            case 143 -> "IMAP";
            case 443 -> "HTTPS";
            case 993 -> "IMAPS";
            case 995 -> "POP3S";
            case 3306 -> "MySQL";
            case 3389 -> "RDP";
            case 5432 -> "PostgreSQL";
            case 8080 -> "HTTP Alt";
            case 8443 -> "HTTPS Alt";
            default -> String.valueOf(port);
        };
    }
    
    /**
     * Checks if the port is typically used for TLS/HTTPS.
     */
    public static boolean isTlsPort(int port) {
        return port == 443 || port == 8443 || port == 993 || 
               port == 995 || port == 465 || port == 636;
    }
    
    /**
     * Checks if the port is typically used for HTTP.
     */
    public static boolean isHttpPort(int port) {
        return port == 80 || port == 8080 || port == 8000 || port == 3000;
    }
    
    /**
     * Checks if the port is DNS.
     */
    public static boolean isDnsPort(int port) {
        return port == 53;
    }
}
