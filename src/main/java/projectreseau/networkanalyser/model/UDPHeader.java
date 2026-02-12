package projectreseau.networkanalyser.model;

import projectreseau.networkanalyser.util.ArrayHelper;

public class UDPHeader {
    private final byte[] data;
    private final int offset;

    public UDPHeader(byte[] data, int offset) {
        this.data = data;
        this.offset = offset;
    }

    public int getSourcePort() {
        return ArrayHelper.extractInteger(data, offset, 2);
    }

    public int getDestinationPort() {
        return ArrayHelper.extractInteger(data, offset + 2, 2);
    }

    public int getLength() {
        return ArrayHelper.extractInteger(data, offset + 4, 2);
    }

    public int getChecksum() {
        return ArrayHelper.extractInteger(data, offset + 6, 2);
    }

    public int getPayloadOffset() {
        return offset + 8;
    }
}
