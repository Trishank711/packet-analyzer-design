package com.packetanalyzer;

public class SniExtractor {
    
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    public static String extract(byte[] payload, int offset, int length) {
        if (!isTLSClientHello(payload, offset, length)) {
            return null;
        }

        // Skip Record Header (5 bytes)
        int current = offset + 5;
        
        // Skip Handshake Header (4 bytes: Type(1) + Length(3))
        // We already checked Type in isTLSClientHello
        current += 4;
        
        // Client Hello Body
        
        // Client Version (2 bytes)
        current += 2;
        
        // Random (32 bytes)
        current += 32;
        
        // Session ID
        if (current >= offset + length) return null;
        int sessionIdLen = payload[current] & 0xFF;
        current += 1 + sessionIdLen;
        
        // Cipher Suites
        if (current + 2 > offset + length) return null;
        int cipherSuitesLen = getUnsignedShort(payload, current);
        current += 2 + cipherSuitesLen;
        
        // Compression Methods
        if (current >= offset + length) return null;
        int compressionMethodsLen = payload[current] & 0xFF;
        current += 1 + compressionMethodsLen;
        
        // Extensions
        if (current + 2 > offset + length) return null;
        int extensionsLen = getUnsignedShort(payload, current);
        current += 2;
        
        int extensionsEnd = current + extensionsLen;
        if (extensionsEnd > offset + length) {
            extensionsEnd = offset + length;
        }
        
        while (current + 4 <= extensionsEnd) {
            int extType = getUnsignedShort(payload, current);
            int extLen = getUnsignedShort(payload, current + 2);
            current += 4;
            
            if (current + extLen > extensionsEnd) break;
            
            if (extType == EXTENSION_SNI) {
                // Parse SNI Extension
                // List Length (2 bytes)
                if (extLen < 2) break;
                int listLen = getUnsignedShort(payload, current);
                int sniEnd = current + 2 + listLen;
                
                int sniCurrent = current + 2;
                while (sniCurrent + 3 <= sniEnd) {
                    int sniType = payload[sniCurrent] & 0xFF;
                    int sniNameLen = getUnsignedShort(payload, sniCurrent + 1);
                    sniCurrent += 3;
                    
                    if (sniCurrent + sniNameLen > sniEnd) break;
                    
                    if (sniType == SNI_TYPE_HOSTNAME) {
                        return new String(payload, sniCurrent, sniNameLen);
                    }
                    
                    sniCurrent += sniNameLen;
                }
            }
            
            current += extLen;
        }
        
        return null;
    }

    private static boolean isTLSClientHello(byte[] payload, int offset, int length) {
        if (length < 9) return false;
        
        // Content Type = 0x16
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) return false;
        
        // Version 0x03xx
        int version = getUnsignedShort(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) return false;
        
        // Handshake Type = 0x01
        // Record header is 5 bytes. Handshake header starts at offset+5.
        if ((payload[offset + 5] & 0xFF) != HANDSHAKE_CLIENT_HELLO) return false;
        
        return true;
    }

    private static int getUnsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset+1] & 0xFF);
    }
}
