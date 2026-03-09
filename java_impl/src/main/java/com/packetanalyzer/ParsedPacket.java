package com.packetanalyzer;

public class ParsedPacket {
    public long timestampSec;
    public long timestampUsec;

    // Ethernet
    public String srcMac;
    public String destMac;
    public int etherType; // uint16

    // IP
    public boolean hasIp = false;
    public int ipVersion; // uint8
    public String srcIp;
    public String destIp;
    public int protocol; // uint8
    public int ttl; // uint8

    // Transport
    public boolean hasTcp = false;
    public boolean hasUdp = false;
    public int srcPort; // uint16
    public int destPort; // uint16

    // TCP specific
    public int tcpFlags; // uint8
    public long seqNumber; // uint32
    public long ackNumber; // uint32

    // Payload
    public int payloadLength;
    public byte[] payloadData; // Reference or copy? Let's use reference (offset/len) or copy.
                               // In Java, slices are ByteBuffer or just offset/len.
                               // For simplicity, let's store offset/len into the original RawPacket data
                               // OR just copy it if needed. The C++ version stores a pointer.
                               // Let's store offset and length into the RawPacket's data array.
    public int payloadOffset;
}
