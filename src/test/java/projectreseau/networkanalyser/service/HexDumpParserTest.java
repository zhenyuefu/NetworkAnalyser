package projectreseau.networkanalyser.service;

import org.junit.jupiter.api.Test;
import projectreseau.networkanalyser.model.Packet;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class HexDumpParserTest {

    @Test
    public void testParseString() {
        String content =
            "0000   ff ff ff ff ff ff 8c 85 90 26 21 c5 08 00 45 00\n" +
            "0010   01 48 48 f1 00 00 ff 11 71 b4 00 00 00 00 ff ff\n" +
            "\n" +
            "0000   8c 85 90 26 21 c5 00 09 0f 09 00 02 08 00 45 10";

        HexDumpParser parser = new HexDumpParser();
        List<Packet> packets = parser.parse(content);

        assertEquals(2, packets.size());
        assertEquals(1, packets.get(0).getId());
        assertEquals(2, packets.get(1).getId());

        // First packet length: 32 bytes (2 lines)
        assertEquals(32, packets.get(0).getData().length);
        assertEquals((byte)0xff, packets.get(0).getData()[0]);

        // Second packet length: 16 bytes (1 line)
        assertEquals(16, packets.get(1).getData().length);
        assertEquals((byte)0x8c, packets.get(1).getData()[0]);
    }
}
