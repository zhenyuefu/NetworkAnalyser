package projectreseau.networkanalyser.ui;

import projectreseau.networkanalyser.model.*;

public class PacketViewModel {
    private final Packet packet;
    private final String protocol;
    private final String src;
    private final String dst;
    private final String info;

    public PacketViewModel(Packet packet) {
        this.packet = packet;

        EthernetHeader eth = new EthernetHeader(packet.getData(), 0);
        String p = eth.getTypeDescription();
        String s = eth.getSourceMac();
        String d = eth.getDestinationMac();
        String i = "";

        try {
            if (eth.getEtherType() == EthernetHeader.TYPE_IP) {
                IPHeader ip = new IPHeader(packet.getData(), eth.getPayloadOffset());
                s = ip.getSourceAddress();
                d = ip.getDestinationAddress();
                p = ip.getProtocolName();

                if (ip.getProtocol() == IPHeader.PROTOCOL_UDP) {
                    UDPHeader udp = new UDPHeader(packet.getData(), ip.getPayloadOffset());
                    int srcPort = udp.getSourcePort();
                    int dstPort = udp.getDestinationPort();

                    if (srcPort == 53 || dstPort == 53) {
                        p = "DNS";
                        DNSHeader dns = new DNSHeader(packet.getData(), udp.getPayloadOffset());
                        i = (dns.isResponse() ? "Response" : "Query") + ", ID: 0x" + Integer.toHexString(dns.getTransactionID());
                    } else if (srcPort == 67 || dstPort == 67 || srcPort == 68 || dstPort == 68) {
                        p = "DHCP";
                        // DHCPHeader dhcp = new DHCPHeader(packet.getData(), udp.getPayloadOffset());
                        i = "DHCP Message";
                    } else {
                        i = "Src Port: " + srcPort + ", Dst Port: " + dstPort;
                    }
                } else if (ip.getProtocol() == IPHeader.PROTOCOL_TCP) {
                    i = "TCP Segment";
                } else if (ip.getProtocol() == IPHeader.PROTOCOL_ICMP) {
                    i = "ICMP Packet";
                }
            } else if (eth.getEtherType() == EthernetHeader.TYPE_ARP) {
                p = "ARP";
                i = "ARP Request/Reply";
            }
        } catch (Exception e) {
            // Malformed packet or parsing error
            i = "Malformed Packet: " + e.getMessage();
        }

        this.protocol = p;
        this.src = s;
        this.dst = d;
        this.info = i;
    }

    public int getId() { return packet.getId(); }
    public String getTime() { return String.format("%.6f", (float) packet.getId() / 1000000); }
    public String getSrc() { return src; }
    public String getDest() { return dst; }
    public String getProtocol() { return protocol; }
    public int getLength() { return packet.getLength(); }
    public String getInfo() { return info; }

    public Packet getPacket() { return packet; }
}
