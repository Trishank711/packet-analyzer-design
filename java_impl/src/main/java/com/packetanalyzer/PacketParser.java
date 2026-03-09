package com.packetanalyzer;

public class PacketParser {

    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        if (raw == null || raw.data == null) return false;

        parsed.timestampSec = raw.header.tsSec;
        parsed.timestampUsec = raw.header.tsUsec;
        
        // Reset flags
        parsed.hasIp = false;
        parsed.hasTcp = false;
        parsed.hasUdp = false;
        parsed.payloadLength = 0;
        parsed.payloadOffset = 0;
        
        byte[] data = raw.data;
        int len = data.length;
        int offset = 0;

        // Ethernet
        if (len < 14) return false;
        parsed.destMac = macToString(data, 0);
        parsed.srcMac = macToString(data, 6);
        parsed.etherType = getUnsignedShort(data, 12);
        offset = 14;

        if (parsed.etherType == 0x0800) { // IPv4
            if (len < offset + 20) return false;
            
            int versionIhl = data[offset] & 0xFF;
            parsed.ipVersion = versionIhl >> 4;
            int ihl = versionIhl & 0x0F;
            
            if (parsed.ipVersion != 4) return false;
            if (ihl < 5) return false;
            
            int ipHeaderLen = ihl * 4;
            if (len < offset + ipHeaderLen) return false;
            
            parsed.hasIp = true;
            parsed.ttl = data[offset + 8] & 0xFF;
            parsed.protocol = data[offset + 9] & 0xFF;
            parsed.srcIp = ipToString(getInt(data, offset + 12));
            parsed.destIp = ipToString(getInt(data, offset + 16));
            
            int protocol = parsed.protocol;
            // int ipOffset = offset; // Unused
            offset += ipHeaderLen;
            
            if (protocol == 6) { // TCP
                if (len < offset + 20) return false;
                parsed.hasTcp = true;
                parsed.srcPort = getUnsignedShort(data, offset);
                parsed.destPort = getUnsignedShort(data, offset + 2);
                parsed.seqNumber = getUnsignedInt(data, offset + 4);
                parsed.ackNumber = getUnsignedInt(data, offset + 8);
                
                int dataOffsetReserved = data[offset + 12] & 0xFF;
                int tcpHeaderLen = (dataOffsetReserved >> 4) * 4;
                
                parsed.tcpFlags = data[offset + 13] & 0xFF;
                
                if (len < offset + tcpHeaderLen) return false;
                offset += tcpHeaderLen;
                
            } else if (protocol == 17) { // UDP
                if (len < offset + 8) return false;
                parsed.hasUdp = true;
                parsed.srcPort = getUnsignedShort(data, offset);
                parsed.destPort = getUnsignedShort(data, offset + 2);
                offset += 8;
            }
        }
        
        // Payload
        if (offset < len) {
            parsed.payloadLength = len - offset;
            parsed.payloadOffset = offset;
        } else {
            parsed.payloadLength = 0;
            parsed.payloadOffset = 0;
        }
        
        return true;
    }

    private static String macToString(byte[] data, int offset) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                data[offset], data[offset+1], data[offset+2],
                data[offset+3], data[offset+4], data[offset+5]);
    }

    private static String ipToString(int ip) {
        return String.format("%d.%d.%d.%d",
                (ip >>> 24) & 0xFF, (ip >>> 16) & 0xFF, (ip >>> 8) & 0xFF, ip & 0xFF);
    }

    private static int getUnsignedShort(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset+1] & 0xFF);
    }

    private static long getUnsignedInt(byte[] data, int offset) {
        return ((long)(data[offset] & 0xFF) << 24) |
               ((long)(data[offset+1] & 0xFF) << 16) |
               ((long)(data[offset+2] & 0xFF) << 8) |
               ((long)(data[offset+3] & 0xFF));
    }
    
    private static int getInt(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 24) |
               ((data[offset+1] & 0xFF) << 16) |
               ((data[offset+2] & 0xFF) << 8) |
               ((data[offset+3] & 0xFF));
    }
}
