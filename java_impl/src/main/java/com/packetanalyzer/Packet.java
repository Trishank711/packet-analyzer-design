package com.packetanalyzer;

public class Packet {
    public long id;
    public long tsSec;
    public long tsUsec;
    public FiveTuple tuple;
    public byte[] data;
    public int tcpFlags;
    public int payloadOffset;
    public int payloadLength;
}
