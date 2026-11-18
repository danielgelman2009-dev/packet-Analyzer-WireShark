using System.Runtime.InteropServices;
using static packet_Analyzer_WireShark_.Network.WinSock;

namespace packet_Analyzer_WireShark_.Network;

public enum SocketProtocol
{
    Tcp,  // reliable, ordered, connection-based (SOCK_STREAM)
    Udp,  // fast, connectionless, no delivery guarantee (SOCK_DGRAM)
}

public class MySocketException : Exception
{
    public int ErrorCode { get; }

    public MySocketException(string operation, int errorCode)
        : base($"{operation} failed: {Describe(errorCode)} (Winsock error {errorCode})")
    {
        ErrorCode = errorCode;
    }

    private static string Describe(int code) => code switch
    {
        10004 => "the call was interrupted (socket closed)",
        10038 => "not a socket",
        10048 => "the address/port is already in use",
        10053 => "the connection was aborted",
        10054 => "the connection was reset by the other side",
        10057 => "the socket is not connected",
        10060 => "the operation timed out",
        10061 => "the connection was refused (is the server running?)",
        _ => "socket error",
    };
}

// Our own socket class. Every network operation goes through the Windows API (WinSock.cs).
// A socket endpoint is defined by IP + Port + Protocol (TCP or UDP).
//
//   TCP: Bind/Listen/Accept on the server, Connect on the client, then SendAll/ReceiveExact
//   UDP: Bind on the server, then SendTo/ReceiveFrom - no connection, every datagram has its own address
public sealed class MySocket : IDisposable
{
    private static readonly object StartupLock = new();
    private static bool _winsockStarted;

    private IntPtr _handle;

    public SocketProtocol Protocol { get; }

    // The other side (set by Connect for a TCP client, by Accept for a TCP server connection)
    public string RemoteIp { get; private set; } = "";
    public int RemotePort { get; private set; }
    public string RemoteAddress => RemoteIp == "" ? "" : $"{RemoteIp}:{RemotePort}";

    // Creates a new socket: SOCK_STREAM + IPPROTO_TCP for TCP, SOCK_DGRAM + IPPROTO_UDP for UDP
    public MySocket(SocketProtocol protocol = SocketProtocol.Tcp)
    {
        EnsureWinsockStarted();
        Protocol = protocol;
        _handle = protocol == SocketProtocol.Tcp
             ? socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            : socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (_handle == INVALID_SOCKET)
            throw LastError("socket");
    }

    private MySocket(IntPtr handle, SocketProtocol protocol, string remoteIp, int remotePort)
    {
        _handle = handle;
        Protocol = protocol;
        RemoteIp = remoteIp;
        RemotePort = remotePort;
    }

    // Winsock must be initialized once per process before any other call
    private static void EnsureWinsockStarted()
    {
        lock (StartupLock)
        {
            if (_winsockStarted)
                return;
            var result = WSAStartup(0x0202, new byte[1024]); // request Winsock version 2.2
            if (result != 0)
                throw new MySocketException("WSAStartup", result);
            _winsockStarted = true;
        }
    }

    // ==================== IP + Port + Protocol ====================

    // The local IP and port of this socket (after Bind, Connect or the first SendTo)
    public (string Ip, int Port) LocalEndPoint
    {
        get
        {
            var address = new SockAddrIn();
            var length = Marshal.SizeOf<SockAddrIn>();
            if (getsockname(_handle, ref address, ref length) == SOCKET_ERROR)
                return ("", 0);
            return (FormatIp(address), ntohs(address.sin_port));
        }
    }

    public string ProtocolName => Protocol == SocketProtocol.Tcp ? "TCP" : "UDP";

    // e.g. "127.0.0.1:62230 -> 127.0.0.1:5050 (TCP)"
    public override string ToString()
    {
        var (ip, port) = LocalEndPoint;
        return RemoteIp == ""
            ? $"{ip}:{port} ({ProtocolName})"
            : $"{ip}:{port} -> {RemoteAddress} ({ProtocolName})";
    }

    // ==================== Server side ====================

    // Attaches the socket to a local IP and port (TCP and UDP)
    public void Bind(string ip, int port)
    {
        var address = MakeAddress(ip, port);
        if (bind(_handle, ref address, Marshal.SizeOf<SockAddrIn>()) == SOCKET_ERROR)
            throw LastError("bind");
    }

    public void Listen(int backlog = 10)
    {
        RequireProtocol(SocketProtocol.Tcp, "Listen");
        if (listen(_handle, backlog) == SOCKET_ERROR)
            throw LastError("listen");
    }

    // Blocks until a client connects, then returns a new socket for talking to that client
    public MySocket Accept()
    {
        RequireProtocol(SocketProtocol.Tcp, "Accept");
        var address = new SockAddrIn();
        var length = Marshal.SizeOf<SockAddrIn>();
        var client = accept(_handle, ref address, ref length);
        if (client == INVALID_SOCKET)
            throw LastError("accept");
        return new MySocket(client, SocketProtocol.Tcp, FormatIp(address), ntohs(address.sin_port));
    }

    // ==================== Client side ====================

    public void Connect(string ip, int port)
    {
        RequireProtocol(SocketProtocol.Tcp, "Connect");
        var address = MakeAddress(ip, port);
        if (connect(_handle, ref address, Marshal.SizeOf<SockAddrIn>()) == SOCKET_ERROR)
            throw LastError("connect");
        RemoteIp = ip;
        RemotePort = port;
    }

    // ==================== TCP: sending and receiving ====================

    // send() may send only part of the data, so keep sending until everything went out
    public void SendAll(byte[] data)
    {
        RequireProtocol(SocketProtocol.Tcp, "SendAll");
        var sent = 0;
        while (sent < data.Length)
        {
            var n = send(_handle, ref data[sent], data.Length - sent, 0);
            if (n == SOCKET_ERROR)
                throw LastError("send");
            sent += n;
        }
    }

    // TCP is a stream: one recv() can return less than we asked for, so loop until the buffer is full.
    // Returns false if the other side closed the connection.
    public bool ReceiveExact(byte[] buffer)
    {
        RequireProtocol(SocketProtocol.Tcp, "ReceiveExact");
        var received = 0;
        while (received < buffer.Length)
        {
            var n = recv(_handle, ref buffer[received], buffer.Length - received, 0);
            if (n == 0)
                return false;
            if (n == SOCKET_ERROR)
                throw LastError("recv");
            received += n;
        }
        return true;
    }

    // ==================== UDP: sending and receiving ====================

    // Sends one datagram to ip:port. UDP sends it whole or not at all - there is no partial send.
    public void SendTo(byte[] data, string ip, int port)
    {
        RequireProtocol(SocketProtocol.Udp, "SendTo");
        if (data.Length == 0)
            throw new ArgumentException("A datagram can't be empty", nameof(data));
        var address = MakeAddress(ip, port);
        if (sendto(_handle, ref data[0], data.Length, 0, ref address, Marshal.SizeOf<SockAddrIn>()) == SOCKET_ERROR)
            throw LastError("sendto");
    }

    // Waits for one datagram. Returns its length and tells who sent it (their IP and port).
    public int ReceiveFrom(byte[] buffer, out string fromIp, out int fromPort)
    {
        RequireProtocol(SocketProtocol.Udp, "ReceiveFrom");
        var address = new SockAddrIn();
        var length = Marshal.SizeOf<SockAddrIn>();
        var n = recvfrom(_handle, ref buffer[0], buffer.Length, 0, ref address, ref length);
        if (n == SOCKET_ERROR)
            throw LastError("recvfrom");
        fromIp = FormatIp(address);
        fromPort = ntohs(address.sin_port);
        return n;
    }

    // How long a receive may wait before failing with error 10060 (0 = wait forever).
    // Important for UDP: a lost datagram never arrives, so without a timeout we'd wait forever.
    public void SetReceiveTimeout(int milliseconds)
    {
        if (setsockopt(_handle, SOL_SOCKET, SO_RCVTIMEO, ref milliseconds, sizeof(int)) == SOCKET_ERROR)
            throw LastError("setsockopt");
    }

    // ==================== Closing ====================

    public void Close()
    {
        var handle = Interlocked.Exchange(ref _handle, INVALID_SOCKET);
        if (handle == INVALID_SOCKET)
            return;
        if (Protocol == SocketProtocol.Tcp)
            shutdown(handle, SD_BOTH);
        closesocket(handle);
    }

    public void Dispose() => Close();

    // ==================== Helpers ====================

    // IP (text) + port (number) -> sockaddr_in, the address structure Winsock works with
    private static SockAddrIn MakeAddress(string ip, int port)
    {
        if (InetPtonW(AF_INET, ip, out var binaryAddress) != 1)
            throw new ArgumentException($"Invalid IPv4 address: {ip}");
        if (port is < 1 or > 65535)
            throw new ArgumentException($"Invalid port: {port} (must be 1-65535)");
        return new SockAddrIn
        {
            sin_family = AF_INET,
            sin_port = htons((ushort)port),
            sin_addr = binaryAddress,
        };
    }

    private static string FormatIp(SockAddrIn address)
    {
        var b = BitConverter.GetBytes(address.sin_addr);
        return $"{b[0]}.{b[1]}.{b[2]}.{b[3]}";
    }

    private void RequireProtocol(SocketProtocol required, string operation)
    {
        if (Protocol != required)
            throw new InvalidOperationException($"{operation} is only for {required.ToString().ToUpper()} sockets");
    }

    private static MySocketException LastError(string operation) =>
        new(operation, Marshal.GetLastPInvokeError());
}
