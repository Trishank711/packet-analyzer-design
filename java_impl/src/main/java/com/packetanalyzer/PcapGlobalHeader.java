package com.packetanalyzer;

public class PcapGlobalHeader {
    public static final int MAGIC_NATIVE = 0xa1b2c3d4;
    public static final int MAGIC_SWAPPED = 0xd4c3b2a1;

    public int magicNumber;
    public int versionMajor; // uint16
    public int versionMinor; // uint16
    public int thiszone;
    public int sigfigs;
    public int snaplen;
    public int network;
}
