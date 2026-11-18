using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace packet_Analyzer_WireShark_;

public record DnsQuestion(string Name, string Type);

public record DnsAnswer(string Name, string Type, uint Ttl, string Data);

public record DnsMessage(
    ushort Id, bool IsResponse, int Opcode, bool Truncated, bool RecursionDesired, bool RecursionAvailable,
    int ResponseCode, List<DnsQuestion> Questions, List<DnsAnswer> Answers, int AuthorityCount, int AdditionalCount)
{
    private const int MaxAnswersInSummary = 4;

    // One line in the style of Wireshark's Info column, e.g.
    //   Standard query 0x1a2b A google.com
    //   Standard query response 0x1a2b A google.com A 142.250.75.14
    public string Summary()
    {
        var sb = new StringBuilder(Opcode switch
        {
            0 => "Standard query",
            1 => "Inverse query",
            2 => "Server status request",
            4 => "Zone change notification",
            5 => "Dynamic update",
            _ => $"Opcode {Opcode}",
        });

        if (IsResponse)
            sb.Append(" response");
        sb.Append($" 0x{Id:x4}");

        if (IsResponse && ResponseCode != 0)
            sb.Append(' ').Append(DnsParser.ResponseCodeName(ResponseCode));

        foreach (var q in Questions)
            sb.Append($" {q.Type} {q.Name}");

        foreach (var a in Answers.Take(MaxAnswersInSummary))
            sb.Append($" {a.Type} {a.Data}");
        if (Answers.Count > MaxAnswersInSummary)
            sb.Append($" (+{Answers.Count - MaxAnswersInSummary} more)");

        return sb.ToString();
    }
}

// Parses DNS messages (RFC 1035) by hand. PacketDotNet stops at UDP/TCP, so everything inside
// the DNS payload (header, questions, answers, name compression) is decoded here.
//
// DNS message layout:
//   Header (12 bytes): ID | flags | QDCOUNT | ANCOUNT | NSCOUNT | ARCOUNT
//   Questions:         NAME | TYPE | CLASS
//   Answers:           NAME | TYPE | CLASS | TTL | RDLENGTH | RDATA
public static class DnsParser
{
    private const int HeaderSize = 12;
    private const int MaxRecords = 64;      // Real messages are far smaller; more means it isn't DNS
    private const int MaxPointerJumps = 32; // Stops crafted packets with compression loops
    private const int MaxNameLength = 1024; // Text length, including escapes
    private const int MaxTxtLength = 200;

    private static readonly Dictionary<ushort, string> TypeNames = new()
    {
        [1] = "A", [2] = "NS", [5] = "CNAME", [6] = "SOA", [12] = "PTR", [13] = "HINFO",
        [15] = "MX", [16] = "TXT", [28] = "AAAA", [33] = "SRV", [41] = "OPT", [47] = "NSEC",
        [64] = "SVCB", [65] = "HTTPS", [255] = "ANY",
    };

    public static string TypeName(ushort type) =>
        TypeNames.TryGetValue(type, out var name) ? name : $"TYPE{type}";

    public static string ResponseCodeName(int code) => code switch
    {
        0 => "No error",
        1 => "Format error",
        2 => "Server failure",
        3 => "No such name",
        4 => "Not implemented",
        5 => "Refused",
        _ => $"Error {code}",
    };

    // Returns null when the bytes are not a valid DNS message. Never throws.
    public static DnsMessage? TryParse(byte[]? data)
    {
        if (data is null || data.Length < HeaderSize)
            return null;
        try
        {
            return ParseCore(data);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    // DNS over TCP puts a 2-byte length in front of each message.
    public static DnsMessage? TryParseTcp(byte[]? data)
    {
        if (data is null || data.Length < 2 + HeaderSize)
            return null;
        var length = BinaryPrimitives.ReadUInt16BigEndian(data);
        return length == data.Length - 2 ? TryParse(data[2..]) : null;
    }

    private static DnsMessage ParseCore(byte[] data)
    {
        var r = new Reader(data);

        var id = r.U16();
        var flags = r.U16();
        int questionCount = r.U16(), answerCount = r.U16(), authorityCount = r.U16(), additionalCount = r.U16();

        if (questionCount > MaxRecords || answerCount > MaxRecords)
            throw new FormatException("Too many records");

        var questions = new List<DnsQuestion>(questionCount);
        for (int i = 0; i < questionCount; i++)
        {
            var name = r.Name();
            var type = r.U16();
            r.U16(); // class (IN = 1)
            questions.Add(new DnsQuestion(name, TypeName(type)));
        }

        var answers = new List<DnsAnswer>(answerCount);
        for (int i = 0; i < answerCount; i++)
            answers.Add(ReadRecord(r));

        return new DnsMessage(
            Id: id,
            IsResponse: (flags & 0x8000) != 0,
            Opcode: (flags >> 11) & 0xF,
            Truncated: (flags & 0x0200) != 0,
            RecursionDesired: (flags & 0x0100) != 0,
            RecursionAvailable: (flags & 0x0080) != 0,
            ResponseCode: flags & 0xF,
            Questions: questions,
            Answers: answers,
            AuthorityCount: authorityCount,
            AdditionalCount: additionalCount);
    }

    private static DnsAnswer ReadRecord(Reader r)
    {
        var name = r.Name();
        var type = r.U16();
        r.U16(); // class
        var ttl = r.U32();
        var length = r.U16();
        r.Need(length);
        var end = r.Pos + length;

        var value = type switch
        {
            1 when length == 4 => new IPAddress(r.Bytes(4)).ToString(),          // A
            28 when length == 16 => new IPAddress(r.Bytes(16)).ToString(),       // AAAA
            2 or 5 or 12 => r.Name(),                                            // NS, CNAME, PTR
            6 => r.Name(),                                                       // SOA: primary server
            15 => $"{r.U16()} {r.Name()}",                                       // MX: preference + server
            16 => ReadTxt(r, end),                                               // TXT
            33 => $"{r.U16()} {r.U16()} {r.U16()} {r.Name()}",                   // SRV: priority weight port target
            _ => $"{length} bytes",
        };

        r.Pos = end; // Continue right after RDATA even if we read only part of it
        return new DnsAnswer(name, TypeName(type), ttl, value);
    }

    private static string ReadTxt(Reader r, int end)
    {
        var parts = new List<string>();
        while (r.Pos < end)
        {
            int len = r.U8();
            if (r.Pos + len > end)
                throw new FormatException("TXT string runs past the record");
            parts.Add(Encoding.ASCII.GetString(r.Bytes(len)));
        }
        var text = "\"" + string.Join("\" \"", parts) + "\"";
        return text.Length > MaxTxtLength ? text[..MaxTxtLength] + "…" : text;
    }

    // Reads a domain name: a list of labels ("google", "com") ending with a 0 byte.
    // A byte starting with bits 11 is a pointer to a name earlier in the message (compression),
    // so "google.com" can be written once and reused by every answer.
    private static string ReadName(byte[] data, ref int pos)
    {
        var sb = new StringBuilder();
        int p = pos, jumps = 0;
        bool jumped = false;

        while (true)
        {
            if (p >= data.Length)
                throw new FormatException("Name runs past the message");

            int len = data[p];
            if (len == 0)
            {
                p++;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (p + 1 >= data.Length)
                    throw new FormatException("Truncated pointer");
                int target = ((len & 0x3F) << 8) | data[p + 1];
                if (!jumped)
                {
                    pos = p + 2; // The name in the record ends after the first pointer
                    jumped = true;
                }
                if (++jumps > MaxPointerJumps || target >= data.Length)
                    throw new FormatException("Bad compression pointer");
                p = target;
                continue;
            }

            if ((len & 0xC0) != 0)
                throw new FormatException("Unsupported label type");
            if (p + 1 + len > data.Length)
                throw new FormatException("Label runs past the message");

            if (sb.Length > 0)
                sb.Append('.');
            AppendLabel(sb, data.AsSpan(p + 1, len));
            if (sb.Length > MaxNameLength)
                throw new FormatException("Name too long");
            p += 1 + len;
        }

        if (!jumped)
            pos = p;
        return sb.Length == 0 ? "<Root>" : sb.ToString();
    }

    // Printable characters as-is; anything else as \ddd (like dig) so the table can't be broken.
    private static void AppendLabel(StringBuilder sb, ReadOnlySpan<byte> label)
    {
        foreach (var b in label)
        {
            if (b is > 0x20 and < 0x7F && b != '.' && b != '\\')
                sb.Append((char)b);
            else
                sb.Append('\\').Append(b.ToString("D3"));
        }
    }

    private sealed class Reader(byte[] data)
    {
        public int Pos;

        public void Need(int count)
        {
            if (count < 0 || Pos + count > data.Length)
                throw new FormatException("Message is truncated");
        }

        public byte U8()
        {
            Need(1);
            return data[Pos++];
        }

        public ushort U16()
        {
            Need(2);
            var value = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(Pos));
            Pos += 2;
            return value;
        }

        public uint U32()
        {
            Need(4);
            var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(Pos));
            Pos += 4;
            return value;
        }

        public ReadOnlySpan<byte> Bytes(int count)
        {
            Need(count);
            var span = data.AsSpan(Pos, count);
            Pos += count;
            return span;
        }

        public string Name() => ReadName(data, ref Pos);
    }
}
