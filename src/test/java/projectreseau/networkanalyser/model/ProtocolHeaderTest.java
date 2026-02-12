package projectreseau.networkanalyser.model;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class ProtocolHeaderTest {

    @Test
    public void testEthernetHeader() {
        // Ethernet frame: Dst: ff:ff:ff:ff:ff:ff, Src: 8c:85:90:26:21:c5, Type: 0800 (IP)
        byte[] data = new byte[] {
            (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
            (byte)0x8c, (byte)0x85, (byte)0x90, (byte)0x26, (byte)0x21, (byte)0xc5,
            (byte)0x08, (byte)0x00
        };

        EthernetHeader eth = new EthernetHeader(data, 0);
        assertEquals("ff:ff:ff:ff:ff:ff", eth.getDestinationMac());
        assertEquals("8c:85:90:26:21:c5", eth.getSourceMac());
        assertEquals(0x0800, eth.getEtherType());
        assertEquals(14, eth.getPayloadOffset());
    }

    @Test
    public void testIPHeader() {
        // IPv4 Header
        // 45 00 00 3c  1c 46 40 00  40 06 b1 e6  ac 10 0a 63  ac 10 0a 0c
        byte[] data = new byte[] {
            (byte)0x45, (byte)0x00, (byte)0x00, (byte)0x3c,
            (byte)0x1c, (byte)0x46, (byte)0x40, (byte)0x00,
            (byte)0x40, (byte)0x06, (byte)0xb1, (byte)0xe6,
            (byte)0xac, (byte)0x10, (byte)0x0a, (byte)0x63,
            (byte)0xac, (byte)0x10, (byte)0x0a, (byte)0x0c
        };

        IPHeader ip = new IPHeader(data, 0);
        assertEquals(4, ip.getVersion());
        assertEquals(20, ip.getHeaderLength()); // 5 * 4
        assertEquals(60, ip.getTotalLength()); // 0x3c
        assertEquals(6, ip.getProtocol()); // TCP
        assertEquals("TCP", ip.getProtocolName());
        assertEquals("172.16.10.99", ip.getSourceAddress());
        assertEquals("172.16.10.12", ip.getDestinationAddress());
    }
}
