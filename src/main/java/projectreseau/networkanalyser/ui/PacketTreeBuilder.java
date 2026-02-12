package projectreseau.networkanalyser.ui;

import projectreseau.networkanalyser.model.*;
import javafx.scene.control.TreeItem;

public class PacketTreeBuilder {

    public static TreeItem<String> build(Packet packet) {
        TreeItem<String> root = new TreeItem<>("Packet " + packet.getId());
        byte[] data = packet.getData();

        // Frame info
        TreeItem<String> frameItem = new TreeItem<>("Frame " + packet.getId() + ": " + data.length + " bytes");
        root.getChildren().add(frameItem);

        try {
            // Ethernet
            EthernetHeader eth = new EthernetHeader(data, 0);
            TreeItem<String> ethItem = new TreeItem<>("Ethernet II, Src: " + eth.getSourceMac() + ", Dst: " + eth.getDestinationMac());
            ethItem.getChildren().add(new TreeItem<>("Destination: " + eth.getDestinationMac()));
            ethItem.getChildren().add(new TreeItem<>("Source: " + eth.getSourceMac()));
            ethItem.getChildren().add(new TreeItem<>("Type: " + String.format("0x%04x", eth.getEtherType()) + " (" + eth.getTypeDescription() + ")"));
            root.getChildren().add(ethItem);

            if (eth.getEtherType() == EthernetHeader.TYPE_IP) {
                IPHeader ip = new IPHeader(data, eth.getPayloadOffset());
                TreeItem<String> ipItem = new TreeItem<>("Internet Protocol Version 4, Src: " + ip.getSourceAddress() + ", Dst: " + ip.getDestinationAddress());
                ipItem.getChildren().add(new TreeItem<>("Version: " + ip.getVersion()));
                ipItem.getChildren().add(new TreeItem<>("Header Length: " + ip.getHeaderLength()));
                ipItem.getChildren().add(new TreeItem<>("Total Length: " + ip.getTotalLength()));
                ipItem.getChildren().add(new TreeItem<>("Identification: 0x" + Integer.toHexString(ip.getIdentification())));
                ipItem.getChildren().add(new TreeItem<>("Time to Live: " + ip.getTTL()));
                ipItem.getChildren().add(new TreeItem<>("Protocol: " + ip.getProtocolName() + " (" + ip.getProtocol() + ")"));
                ipItem.getChildren().add(new TreeItem<>("Header Checksum: 0x" + Integer.toHexString(ip.getChecksum())));
                ipItem.getChildren().add(new TreeItem<>("Source: " + ip.getSourceAddress()));
                ipItem.getChildren().add(new TreeItem<>("Destination: " + ip.getDestinationAddress()));
                root.getChildren().add(ipItem);

                if (ip.getProtocol() == IPHeader.PROTOCOL_UDP) {
                    UDPHeader udp = new UDPHeader(data, ip.getPayloadOffset());
                    TreeItem<String> udpItem = new TreeItem<>("User Datagram Protocol, Src Port: " + udp.getSourcePort() + ", Dst Port: " + udp.getDestinationPort());
                    udpItem.getChildren().add(new TreeItem<>("Source Port: " + udp.getSourcePort()));
                    udpItem.getChildren().add(new TreeItem<>("Destination Port: " + udp.getDestinationPort()));
                    udpItem.getChildren().add(new TreeItem<>("Length: " + udp.getLength()));
                    udpItem.getChildren().add(new TreeItem<>("Checksum: 0x" + Integer.toHexString(udp.getChecksum())));
                    root.getChildren().add(udpItem);

                    int srcPort = udp.getSourcePort();
                    int dstPort = udp.getDestinationPort();

                    if (srcPort == 53 || dstPort == 53) {
                        DNSHeader dns = new DNSHeader(data, udp.getPayloadOffset());
                        TreeItem<String> dnsItem = new TreeItem<>("Domain Name System (" + (dns.isResponse() ? "response" : "query") + ")");
                        dnsItem.getChildren().add(new TreeItem<>("Transaction ID: 0x" + Integer.toHexString(dns.getTransactionID())));
                        dnsItem.getChildren().add(new TreeItem<>("Flags: 0x" + Integer.toHexString(dns.getFlags())));
                        dnsItem.getChildren().add(new TreeItem<>("Questions: " + dns.getQuestionCount()));
                        dnsItem.getChildren().add(new TreeItem<>("Answer RRs: " + dns.getAnswerCount()));
                        dnsItem.getChildren().add(new TreeItem<>("Authority RRs: " + dns.getAuthorityCount()));
                        dnsItem.getChildren().add(new TreeItem<>("Additional RRs: " + dns.getAdditionalCount()));
                        root.getChildren().add(dnsItem);
                    } else if (srcPort == 67 || dstPort == 67 || srcPort == 68 || dstPort == 68) {
                        DHCPHeader dhcp = new DHCPHeader(data, udp.getPayloadOffset());
                        TreeItem<String> dhcpItem = new TreeItem<>("Dynamic Host Configuration Protocol");
                        dhcpItem.getChildren().add(new TreeItem<>("Message type: " + dhcp.getMessageType()));
                        dhcpItem.getChildren().add(new TreeItem<>("Hardware type: " + dhcp.getHardwareType()));
                        dhcpItem.getChildren().add(new TreeItem<>("Hardware address length: " + dhcp.getHardwareAddressLength()));
                        dhcpItem.getChildren().add(new TreeItem<>("Hops: " + dhcp.getHops()));
                        dhcpItem.getChildren().add(new TreeItem<>("Transaction ID: 0x" + Long.toHexString(dhcp.getTransactionID())));
                        dhcpItem.getChildren().add(new TreeItem<>("Seconds elapsed: " + dhcp.getSecondsElapsed()));
                        dhcpItem.getChildren().add(new TreeItem<>("Bootp flags: 0x" + Integer.toHexString(dhcp.getFlags())));
                        dhcpItem.getChildren().add(new TreeItem<>("Client IP address: " + dhcp.getClientIP()));
                        dhcpItem.getChildren().add(new TreeItem<>("Your (client) IP address: " + dhcp.getYourIP()));
                        dhcpItem.getChildren().add(new TreeItem<>("Next server IP address: " + dhcp.getServerIP()));
                        dhcpItem.getChildren().add(new TreeItem<>("Relay agent IP address: " + dhcp.getRelayIP()));
                        dhcpItem.getChildren().add(new TreeItem<>("Magic cookie: 0x" + Integer.toHexString(dhcp.getMagicCookie())));
                        root.getChildren().add(dhcpItem);
                    }
                }
            } else if (eth.getEtherType() == EthernetHeader.TYPE_ARP) {
                 TreeItem<String> arpItem = new TreeItem<>("Address Resolution Protocol");
                 // Add basic info if needed
                 root.getChildren().add(arpItem);
            }
        } catch (Exception e) {
            root.getChildren().add(new TreeItem<>("Error parsing packet: " + e.getMessage()));
        }

        return root;
    }
}
