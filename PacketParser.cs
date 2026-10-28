using PacketDotNet;

namespace packet_Analyzer_WireShark_;

public record ParsedPacket(string Protocol, string? SrcIp, string? DstIp, int? SrcPort, int? DstPort, string Info);

// Turns raw bytes into the fields shown in the packet table (like Wireshark's summary line).
public static class PacketParser
{
    private static readonly Dictionary<int, string> WellKnownPorts = new()
    {
        [20] = "FTP-DATA", [21] = "FTP", [22] = "SSH", [23] = "TELNET", [25] = "SMTP",
        [53] = "DNS", [67] = "DHCP", [68] = "DHCP", [80] = "HTTP", [110] = "POP3",
        [123] = "NTP", [137] = "NBNS", [143] = "IMAP", [443] = "TLS", [445] = "SMB",
        [1900] = "SSDP", [3389] = "RDP", [5353] = "MDNS", [8080] = "HTTP",
    };

    // PacketDotNet parses lazily, so a truncated packet can throw on any property access,
    // not only in ParsePacket. Never let that escape into the capture thread.
    public static ParsedPacket Parse(LinkLayers linkLayer, byte[] data)
    {
        try
        {
            return ParseCore(Packet.ParsePacket(linkLayer, data), data);
        }
        catch
        {
            return new ParsedPacket("UNKNOWN", null, null, null, null, "Malformed packet");
        }
    }

    private static ParsedPacket ParseCore(Packet packet, byte[] data)
    {
        if (packet.Extract<ArpPacket>() is { } arp)
        {
            var sender = arp.SenderProtocolAddress.ToString();
            var target = arp.TargetProtocolAddress.ToString();
            var info = arp.Operation == ArpOperation.Request
                ? $"Who has {target}? Tell {sender}"
                : $"{sender} is at {arp.SenderHardwareAddress}";
            return new ParsedPacket("ARP", sender, target, null, null, info);
        }

        if (packet.Extract<IPPacket>() is not { } ip)
            return new ParsedPacket(packet.GetType().Name.Replace("Packet", "").ToUpperInvariant(),
                null, null, null, null, $"{data.Length} bytes");

        var src = ip.SourceAddress.ToString();
        var dst = ip.DestinationAddress.ToString();

        if (ip.Extract<TcpPacket>() is { } tcp)
        {
            var flags = new List<string>();
            if (tcp.Synchronize) flags.Add("SYN");
            if (tcp.Acknowledgment) flags.Add("ACK");
            if (tcp.Push) flags.Add("PSH");
            if (tcp.Finished) flags.Add("FIN");
            if (tcp.Reset) flags.Add("RST");
            var info = $"{tcp.SourcePort} → {tcp.DestinationPort} [{string.Join(", ", flags)}] Len={tcp.PayloadData?.Length ?? 0}";
            return new ParsedPacket(AppProtocol(tcp.SourcePort, tcp.DestinationPort) ?? "TCP",
                src, dst, tcp.SourcePort, tcp.DestinationPort, info);
        }

        if (ip.Extract<UdpPacket>() is { } udp)
        {
            var info = $"{udp.SourcePort} → {udp.DestinationPort} Len={udp.PayloadData?.Length ?? 0}";
            return new ParsedPacket(AppProtocol(udp.SourcePort, udp.DestinationPort) ?? "UDP",
                src, dst, udp.SourcePort, udp.DestinationPort, info);
        }

        if (ip.Extract<IcmpV4Packet>() is { } icmp)
            return new ParsedPacket("ICMP", src, dst, null, null, icmp.TypeCode.ToString());

        if (ip.Extract<IcmpV6Packet>() is { } icmp6)
            return new ParsedPacket("ICMPv6", src, dst, null, null, icmp6.Type.ToString());

        return new ParsedPacket(ip.Protocol.ToString().ToUpperInvariant(), src, dst, null, null, $"{data.Length} bytes");
    }

    private static string? AppProtocol(int srcPort, int dstPort) =>
        WellKnownPorts.TryGetValue(Math.Min(srcPort, dstPort), out var name) ? name
        : WellKnownPorts.TryGetValue(dstPort, out name) ? name
        : WellKnownPorts.TryGetValue(srcPort, out name) ? name
        : null;
}
