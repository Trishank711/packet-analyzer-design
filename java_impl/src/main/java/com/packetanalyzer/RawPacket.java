package com.packetanalyzer;

import java.nio.ByteBuffer;

public class RawPacket {
    public PcapPacketHeader header;
    public byte[] data;

    public RawPacket() {
        header = new PcapPacketHeader();
    }
}
