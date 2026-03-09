package com.packetanalyzer;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;

public class PcapWriter implements AutoCloseable {
    private FileOutputStream fos;
    private FileChannel channel;
    private ByteBuffer headerBuffer;

    public boolean open(String filename, PcapGlobalHeader globalHeader) {
        try {
            fos = new FileOutputStream(filename);
            channel = fos.getChannel();
            
            // Use Little Endian for writing by default (standard PCAP)
            headerBuffer = ByteBuffer.allocate(24);
            headerBuffer.order(ByteOrder.LITTLE_ENDIAN);
            
            headerBuffer.putInt(PcapGlobalHeader.MAGIC_NATIVE);
            headerBuffer.putShort((short) globalHeader.versionMajor);
            headerBuffer.putShort((short) globalHeader.versionMinor);
            headerBuffer.putInt(globalHeader.thiszone);
            headerBuffer.putInt(globalHeader.sigfigs);
            headerBuffer.putInt(globalHeader.snaplen);
            headerBuffer.putInt(globalHeader.network);
            
            headerBuffer.flip();
            channel.write(headerBuffer);
            
            // Re-allocate for packet headers
            headerBuffer = ByteBuffer.allocate(16);
            headerBuffer.order(ByteOrder.LITTLE_ENDIAN);
            
            return true;
        } catch (IOException e) {
            System.err.println("Cannot open output file: " + filename);
            e.printStackTrace();
            return false;
        }
    }

    public synchronized void writePacket(RawPacket packet) {
        if (channel == null || !channel.isOpen()) return;
        
        try {
            headerBuffer.clear();
            headerBuffer.putInt((int) packet.header.tsSec);
            headerBuffer.putInt((int) packet.header.tsUsec);
            headerBuffer.putInt(packet.data.length);
            headerBuffer.putInt(packet.data.length); // orig_len assumed same
            headerBuffer.flip();
            
            channel.write(headerBuffer);
            channel.write(ByteBuffer.wrap(packet.data));
            
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
    
    // Overload for writing manual packet data
    public synchronized void writePacket(long tsSec, long tsUsec, byte[] data) {
         if (channel == null || !channel.isOpen()) return;
        
        try {
            headerBuffer.clear();
            headerBuffer.putInt((int) tsSec);
            headerBuffer.putInt((int) tsUsec);
            headerBuffer.putInt(data.length);
            headerBuffer.putInt(data.length);
            headerBuffer.flip();
            
            channel.write(headerBuffer);
            channel.write(ByteBuffer.wrap(data));
            
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    @Override
    public void close() {
        try {
            if (channel != null) channel.close();
            if (fos != null) fos.close();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
}
