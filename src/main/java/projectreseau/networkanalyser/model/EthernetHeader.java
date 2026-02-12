package projectreseau.networkanalyser.model;

import projectreseau.networkanalyser.util.ArrayHelper;

public class EthernetHeader {
    public static final int TYPE_IP = 0x0800;
    public static final int TYPE_ARP = 0x0806;
    public static final int TYPE_IPV6 = 0x86dd;

    private final byte[] data;
    private final int offset;

    public EthernetHeader(byte[] data, int offset) {
        this.data = data;
        this.offset = offset;
    }

    public String getSourceMac() {
        return extractMac(data, offset + 6);
    }

    public String getDestinationMac() {
        return extractMac(data, offset);
    }

    public int getEtherType() {
        return ArrayHelper.extractInteger(data, offset + 12, 2);
    }

    public int getPayloadOffset() {
        return offset + 14;
    }

    private static String extractMac(byte[] bytes, int pos) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", bytes[pos + i]));
        }
        return sb.toString();
    }

    public String getTypeDescription() {
        int type = getEtherType();
        return switch (type) {
            case TYPE_IP -> "IPv4";
            case TYPE_ARP -> "ARP";
            case TYPE_IPV6 -> "IPv6";
            default -> String.format("0x%04x", type);
        };
    }
}
