package projectreseau.networkanalyser.model;

/**
 * Represents a network packet.
 * Holds the raw data and metadata.
 */
public class Packet {
    private final byte[] data;
    private final int id;

    public Packet(int id, byte[] data) {
        this.id = id;
        this.data = data;
    }

    public byte[] getData() {
        return data;
    }

    public int getId() {
        return id;
    }

    public int getLength() {
        return data.length;
    }
}
