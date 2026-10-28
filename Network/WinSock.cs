using System.Runtime.InteropServices;

namespace packet_Analyzer_WireShark_.Network;

// Direct calls into the Windows socket library (Winsock, ws2_32.dll).
// MySocket is built on top of these functions instead of .NET's ready-made Socket class.
// The operating system still implements TCP/IP itself - we only use its API.
internal static class WinSock
{
    public const int AF_INET = 2;         // IPv4
    public const int SOCK_STREAM = 1;     // stream socket (TCP)
    public const int SOCK_DGRAM = 2;      // datagram socket (UDP)
    public const int IPPROTO_TCP = 6;
    public const int IPPROTO_UDP = 17;
    public const int SOCKET_ERROR = -1;
    public const int SD_BOTH = 2;         // shutdown sending and receiving
    public const int SOL_SOCKET = 0xffff;
    public const int SO_RCVTIMEO = 0x1006; // receive timeout in milliseconds
    public static readonly IntPtr INVALID_SOCKET = new(-1);

    // struct sockaddr_in from the Windows headers: an IPv4 address + port (16 bytes)
    [StructLayout(LayoutKind.Sequential)]
    public struct SockAddrIn
    {
        public short sin_family;
        public ushort sin_port;   // network byte order (big-endian)
        public uint sin_addr;     // network byte order
        public ulong sin_zero;    // padding
    }

    // WSADATA is filled by Windows; its layout differs between 32/64 bit, so a big buffer is enough
    [DllImport("ws2_32.dll")]
    public static extern int WSAStartup(ushort wVersionRequested, byte[] lpWSAData);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern IntPtr socket(int af, int type, int protocol);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int bind(IntPtr s, ref SockAddrIn name, int namelen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int listen(IntPtr s, int backlog);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern IntPtr accept(IntPtr s, ref SockAddrIn addr, ref int addrlen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int connect(IntPtr s, ref SockAddrIn name, int namelen);

    // "ref byte" passes a pointer to that byte, so we can send/receive from the middle of an array
    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int send(IntPtr s, ref byte buf, int len, int flags);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int recv(IntPtr s, ref byte buf, int len, int flags);

    // UDP: send one datagram to an address / receive one datagram and learn who sent it
    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int sendto(IntPtr s, ref byte buf, int len, int flags, ref SockAddrIn to, int tolen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int recvfrom(IntPtr s, ref byte buf, int len, int flags, ref SockAddrIn from, ref int fromlen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int setsockopt(IntPtr s, int level, int optname, ref int optval, int optlen);

    // The local IP and port the operating system gave this socket
    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int getsockname(IntPtr s, ref SockAddrIn name, ref int namelen);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int shutdown(IntPtr s, int how);

    [DllImport("ws2_32.dll", SetLastError = true)]
    public static extern int closesocket(IntPtr s);

    [DllImport("ws2_32.dll")]
    public static extern ushort htons(ushort hostshort);

    [DllImport("ws2_32.dll")]
    public static extern ushort ntohs(ushort netshort);

    // Converts text like "127.0.0.1" to the binary address Winsock expects. Returns 1 on success.
    [DllImport("ws2_32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int InetPtonW(int family, string addrString, out uint addrBuf);
}
