package projectreseau.networkanalyser.model;

import projectreseau.networkanalyser.util.ArrayHelper;

public class DNSHeader {
    private final byte[] data;
    private final int offset;

    public DNSHeader(byte[] data, int offset) {
        this.data = data;
        this.offset = offset;
    }

    public int getTransactionID() {
        return ArrayHelper.extractInteger(data, offset, 2);
    }

    public int getFlags() {
        return ArrayHelper.extractInteger(data, offset + 2, 2);
    }

    public boolean isResponse() {
        return (getFlags() >> 15) == 1;
    }

    public int getQuestionCount() {
        return ArrayHelper.extractInteger(data, offset + 4, 2);
    }

    public int getAnswerCount() {
        return ArrayHelper.extractInteger(data, offset + 6, 2);
    }

    public int getAuthorityCount() {
        return ArrayHelper.extractInteger(data, offset + 8, 2);
    }

    public int getAdditionalCount() {
        return ArrayHelper.extractInteger(data, offset + 10, 2);
    }

    public int getPayloadOffset() {
        return offset + 12;
    }
}
