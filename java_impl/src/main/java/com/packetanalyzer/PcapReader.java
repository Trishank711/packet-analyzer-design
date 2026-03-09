package com.packetanalyzer;

import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;

public class PcapReader implements AutoCloseable {
    private FileInputStream fis;
    private FileChannel channel;
    private PcapGlobalHeader globalHeader;
    private boolean needsByteSwap = false;
    private ByteBuffer headerBuffer;

    public boolean open(String filename) {
        try {
            fis = new FileInputStream(filename);
            channel = fis.getChannel();
            
            // Read Global Header (24 bytes)
            ByteBuffer buffer = ByteBuffer.allocate(24);
            buffer.order(ByteOrder.LITTLE_ENDIAN); // Start with LE assumption
            if (channel.read(buffer) != 24) {
                System.err.println("Error: Could not read PCAP global header");
                close();
                return false;
            }
            buffer.flip();

            globalHeader = new PcapGlobalHeader();
            globalHeader.magicNumber = buffer.getInt();
            
            if (globalHeader.magicNumber == PcapGlobalHeader.MAGIC_NATIVE) {
                needsByteSwap = false;
                buffer.order(ByteOrder.nativeOrder()); // Actually PCAP native is usually Little Endian on x86
                // But wait, the magic number tells us the order of the file relative to the reader.
                // 0xa1b2c3d4 read as LE is 0xa1b2c3d4 (if file is LE).
                // If we read 0xa1b2c3d4, then the file is same endianness as us.
                // If we read 0xd4c3b2a1, then it's swapped.
                
                // Let's rely on the value we just read.
                // If we read 0xa1b2c3d4 using LE buffer, it means the file IS LE.
                // If we read 0xd4c3b2a1 using LE buffer, it means the file is BE (swapped relative to LE).
                
                // Let's simplify. We read int. If it is 0xa1b2c3d4, then our buffer order matches file order.
                // If it is 0xd4c3b2a1, we need to swap.
            } else if (globalHeader.magicNumber == PcapGlobalHeader.MAGIC_SWAPPED) {
                 // The file is in the opposite order of what we used (LE). So it's BE.
                 needsByteSwap = true;
                 buffer.order(ByteOrder.BIG_ENDIAN);
                 // Re-read magic number to be sure? No, just proceed.
            } else {
                 // Try Big Endian initial read
                 buffer.clear();
                 buffer.order(ByteOrder.BIG_ENDIAN);
                 channel.position(0);
                 channel.read(buffer);
                 buffer.flip();
                 int magic = buffer.getInt();
                 if (magic == PcapGlobalHeader.MAGIC_NATIVE) {
                     needsByteSwap = false;
                 } else if (magic == PcapGlobalHeader.MAGIC_SWAPPED) {
                     needsByteSwap = true;
                     buffer.order(ByteOrder.LITTLE_ENDIAN);
                 } else {
                     System.err.printf("Error: Invalid PCAP magic number: 0x%08X%n", globalHeader.magicNumber);
                     close();
                     return false;
                 }
            }

            // Now read the rest of the header with correct order
            globalHeader.versionMajor = Short.toUnsignedInt(buffer.getShort());
            globalHeader.versionMinor = Short.toUnsignedInt(buffer.getShort());
            globalHeader.thiszone = buffer.getInt();
            globalHeader.sigfigs = buffer.getInt();
            globalHeader.snaplen = buffer.getInt();
            globalHeader.network = buffer.getInt();

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + globalHeader.versionMajor + "." + globalHeader.versionMinor);
            System.out.println("  Snaplen: " + Integer.toUnsignedLong(globalHeader.snaplen) + " bytes");
            System.out.println("  Link type: " + globalHeader.network + (globalHeader.network == 1 ? " (Ethernet)" : ""));

            headerBuffer = ByteBuffer.allocate(16);
            headerBuffer.order(buffer.order());

            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename);
            e.printStackTrace();
            return false;
        }
    }

    public void close() {
        try {
            if (channel != null) channel.close();
            if (fis != null) fis.close();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    public boolean readNextPacket(RawPacket packet) {
        if (channel == null || !channel.isOpen()) return false;

        try {
            headerBuffer.clear();
            if (channel.read(headerBuffer) != 16) {
                return false; // EOF
            }
            headerBuffer.flip();

            packet.header.tsSec = Integer.toUnsignedLong(headerBuffer.getInt());
            packet.header.tsUsec = Integer.toUnsignedLong(headerBuffer.getInt());
            packet.header.inclLen = headerBuffer.getInt();
            packet.header.origLen = headerBuffer.getInt();

            // Validate length
            long snaplen = Integer.toUnsignedLong(globalHeader.snaplen);
            long inclLen = Integer.toUnsignedLong(packet.header.inclLen);

            if (inclLen > snaplen || inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + inclLen);
                return false;
            }

            ByteBuffer dataBuffer = ByteBuffer.allocate((int) inclLen);
            if (channel.read(dataBuffer) != inclLen) {
                System.err.println("Error: Could not read packet data");
                return false;
            }
            packet.data = dataBuffer.array();
            return true;

        } catch (IOException e) {
            return false;
        }
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }
}
