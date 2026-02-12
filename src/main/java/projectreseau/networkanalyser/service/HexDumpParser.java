package projectreseau.networkanalyser.service;

import projectreseau.networkanalyser.model.Packet;

import java.io.*;
import java.util.ArrayList;
import java.util.List;

public class HexDumpParser {

    public List<Packet> parse(File file) throws IOException {
        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            return parse(reader);
        }
    }

    public List<Packet> parse(String content) {
        try (BufferedReader reader = new BufferedReader(new StringReader(content))) {
            return parse(reader);
        } catch (IOException e) {
            // Should not happen with StringReader
            e.printStackTrace();
            return new ArrayList<>();
        }
    }

    public List<Packet> parse(BufferedReader reader) throws IOException {
        List<Packet> packets = new ArrayList<>();
        int packetId = 1;
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int expectedOffset = 0; // The next expected byte offset within the current packet

        // However, the file offsets are absolute for the packet (start at 0 for each packet).
        // Yes, 00000000, 00000010, etc.
        // My logic for expectedOffset assumes this.

        String line;
        while ((line = reader.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) continue;

            String[] parts = line.split("\\s+");
            if (parts.length < 2) continue;

            try {
                // First part must be offset
                long offsetLong = Long.parseLong(parts[0], 16);
                int offset = (int) offsetLong;

                if (offset == 0) {
                     if (buffer.size() > 0) {
                        packets.add(new Packet(packetId++, buffer.toByteArray()));
                        buffer.reset();
                     }
                     expectedOffset = 0;
                }

                if (offset != expectedOffset) {
                     // If the offset is not what we expect (e.g. we expected 0010 but got 0020),
                     // it means we missed data or the file is malformed.
                     // We skip this line to avoid corrupting the packet.
                     // Note: offset == 0 is handled above, setting expectedOffset to 0.
                     continue;
                }

                // Parse bytes
                for (int i = 1; i < parts.length; i++) {
                    String token = parts[i];
                    if (token.length() == 2) {
                         try {
                             int b = Integer.parseInt(token, 16);
                             buffer.write(b);
                             expectedOffset++;
                         } catch (NumberFormatException e) {
                             // Not a byte (e.g. text starting)
                             break;
                         }
                    } else {
                        // Not a byte (e.g. text starting)
                        break;
                    }
                }

            } catch (NumberFormatException e) {
                // Line doesn't start with hex offset, ignore
                continue;
            }
        }

        // Add last packet
        if (buffer.size() > 0) {
            packets.add(new Packet(packetId++, buffer.toByteArray()));
        }

        return packets;
    }
}
