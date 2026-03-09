package com.packetanalyzer;

public class PcapPacketHeader {
    public long tsSec;   // uint32
    public long tsUsec;  // uint32
    public int inclLen;  // uint32
    public int origLen;  // uint32
}
