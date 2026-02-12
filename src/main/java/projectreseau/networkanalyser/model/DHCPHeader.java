package projectreseau.networkanalyser.model;

import projectreseau.networkanalyser.util.ArrayHelper;

public class DHCPHeader {
    private final byte[] data;
    private final int offset;

    public DHCPHeader(byte[] data, int offset) {
        this.data = data;
        this.offset = offset;
    }

    public int getMessageType() {
        return data[offset] & 0xFF;
    }

    public int getHardwareType() {
        return data[offset + 1] & 0xFF;
    }

    public int getHardwareAddressLength() {
        return data[offset + 2] & 0xFF;
    }

    public int getHops() {
        return data[offset + 3] & 0xFF;
    }

    public long getTransactionID() {
        return ArrayHelper.extractIntegerLong(data, offset + 4, 4);
    }

    public int getSecondsElapsed() {
        return ArrayHelper.extractInteger(data, offset + 8, 2);
    }

    public int getFlags() {
        return ArrayHelper.extractInteger(data, offset + 10, 2);
    }

    public String getClientIP() {
        return ipToString(offset + 12);
    }

    public String getYourIP() {
        return ipToString(offset + 16);
    }

    public String getServerIP() {
        return ipToString(offset + 20);
    }

    public String getRelayIP() {
        return ipToString(offset + 24);
    }

    public int getMagicCookie() {
         return ArrayHelper.extractInteger(data, offset + 236, 4);
    }

    public int getOptionsOffset() {
        return offset + 240;
    }

    private String ipToString(int pos) {
        return String.format("%d.%d.%d.%d",
            data[pos] & 0xFF, data[pos + 1] & 0xFF, data[pos + 2] & 0xFF, data[pos + 3] & 0xFF);
    }
}
