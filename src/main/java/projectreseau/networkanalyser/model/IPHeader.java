package projectreseau.networkanalyser.model;

import projectreseau.networkanalyser.util.ArrayHelper;

public class IPHeader {
    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;
    public static final int PROTOCOL_IPV6 = 41;

    private final byte[] data;
    private final int offset;

    public IPHeader(byte[] data, int offset) {
        this.data = data;
        this.offset = offset;
    }

    public int getVersion() {
        return (data[offset] >> 4) & 0xF;
    }

    public int getHeaderLength() {
        return (data[offset] & 0xF) * 4;
    }

    public int getTotalLength() {
        return ArrayHelper.extractInteger(data, offset + 2, 2);
    }

    public int getIdentification() {
        return ArrayHelper.extractInteger(data, offset + 4, 2);
    }

    public int getFragmentOffset() {
        return ArrayHelper.extractInteger(data, offset + 6, 2) & 0x1FFF;
    }

    public int getTTL() {
        return data[offset + 8] & 0xFF;
    }

    public int getProtocol() {
        return data[offset + 9] & 0xFF;
    }

    public int getChecksum() {
        return ArrayHelper.extractInteger(data, offset + 10, 2);
    }

    public String getSourceAddress() {
        return ipToString(offset + 12);
    }

    public String getDestinationAddress() {
        return ipToString(offset + 16);
    }

    public int getPayloadOffset() {
        return offset + getHeaderLength();
    }

    private String ipToString(int pos) {
        return String.format("%d.%d.%d.%d",
            data[pos] & 0xFF, data[pos + 1] & 0xFF, data[pos + 2] & 0xFF, data[pos + 3] & 0xFF);
    }

    public String getProtocolName() {
        return switch(getProtocol()) {
            case PROTOCOL_ICMP -> "ICMP";
            case PROTOCOL_TCP -> "TCP";
            case PROTOCOL_UDP -> "UDP";
            case PROTOCOL_IPV6 -> "IPv6";
            default -> "Unknown (" + getProtocol() + ")";
        };
    }
}
