using System.Buffers.Binary;
using System.Text.Json;

namespace packet_Analyzer_WireShark_.Network;

// A message from the client: a command and its arguments, e.g. LOGIN {email, password}
public record Request(string Command, Dictionary<string, string>? Args = null);

// The server's answer: success/failure, a text message and optional data
public record Response(bool Ok, string Message, JsonElement? Data = null);

// The application protocol on top of the socket. The message itself is always UTF-8 JSON.
//
// TCP delivers a stream of bytes with no message boundaries, so every message is framed as:
//
//   [ 4 bytes: payload length, big-endian ][ payload: the message as UTF-8 JSON ]
//
// The receiver first reads exactly 4 bytes, then reads exactly that many bytes of payload.
//
// UDP keeps message boundaries: one datagram = one whole message, so no length header is needed.
public static class Protocol
{
    public const int MaxMessageSize = 1024 * 1024; // 1 MB - protects against a bad length header
    public const int MaxDatagramSize = 65507;      // the largest UDP payload over IPv4

    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public static void Send<T>(MySocket socket, T message)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, payload.Length);
        payload.CopyTo(frame, 4);
        socket.SendAll(frame);
    }

    // Returns null if the other side closed the connection
    public static T? Receive<T>(MySocket socket) where T : class
    {
        var header = new byte[4];
        if (!socket.ReceiveExact(header))
            return null;

        var length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length < 0 || length > MaxMessageSize)
            throw new InvalidDataException($"Invalid message length: {length}");

        var payload = new byte[length];
        if (!socket.ReceiveExact(payload))
            return null;

        return JsonSerializer.Deserialize<T>(payload, JsonOptions);
    }

    // ==================== UDP ====================

    public static void SendDatagram<T>(MySocket socket, T message, string ip, int port)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, JsonOptions);
        if (payload.Length > MaxDatagramSize)
            throw new InvalidDataException($"Message too big for one UDP datagram ({payload.Length} bytes)");
        socket.SendTo(payload, ip, port);
    }

    // Waits for one datagram and tells who sent it. Returns null for an empty datagram.
    public static T? ReceiveDatagram<T>(MySocket socket, out string fromIp, out int fromPort) where T : class
    {
        var buffer = new byte[MaxDatagramSize];
        var length = socket.ReceiveFrom(buffer, out fromIp, out fromPort);
        if (length == 0)
            return null;
        return JsonSerializer.Deserialize<T>(buffer.AsSpan(0, length), JsonOptions);
    }

    public static Response Ok(string message, object? data = null) =>
        new(true, message, data == null ? null : JsonSerializer.SerializeToElement(data, JsonOptions));

    public static Response Error(string message) => new(false, message);
}
