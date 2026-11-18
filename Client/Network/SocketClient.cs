using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace packet_Analyzer_WireShark_.Network;

// Console client that talks to SocketServer through MySocket + Protocol.
// You choose the IP, the port and the protocol (TCP or UDP) when it starts.
// Start it with:  dotnet run -- client      (or StartClient.bat)
public static class SocketClient
{
    private const int UdpTimeoutMs = 2000;

    // For printing the data nicely (indented, Hebrew shown as letters and not as ד...)
    private static readonly JsonSerializerOptions PrintOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static void Run(string defaultIp)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.InputEncoding = Encoding.UTF8;
        Console.WriteLine("=== Packet Analyzer - Socket Client ===");
        Console.WriteLine("Press Enter to accept the value in [brackets].");
        Console.WriteLine();

        // ===== IP + Protocol + Port =====
        var ip = Ask("Server IP", defaultIp, IsValidIp);
        var protocol = Ask("Protocol TCP/UDP", "TCP", v => v.ToUpperInvariant() is "TCP" or "UDP").ToUpperInvariant() == "UDP"
            ? SocketProtocol.Udp
            : SocketProtocol.Tcp;
        var defaultPort = protocol == SocketProtocol.Tcp ? SocketServer.TcpPort : SocketServer.UdpPort;
        var port = int.Parse(Ask("Server port", defaultPort.ToString(), v => int.TryParse(v, out var p) && p is >= 1 and <= 65535));
        Console.WriteLine();
        Console.WriteLine($"Server endpoint:  {ip} : {port} : {protocol.ToString().ToUpper()}");

        if (protocol == SocketProtocol.Tcp)
            RunTcp(ip, port);
        else
            RunUdp(ip, port);
    }

    // ==================== TCP ====================

    private static void RunTcp(string ip, int port)
    {
        using var socket = new MySocket(SocketProtocol.Tcp);
        try
        {
            socket.Connect(ip, port);
        }
        catch (MySocketException ex)
        {
            Console.WriteLine(ex.Message);
            Console.WriteLine("Make sure the server is running (StartServer.bat).");
            return;
        }
        Console.WriteLine($"Connected:        {socket}");
        Console.WriteLine();

        // Log in first
        while (true)
        {
            Console.Write("Email: ");
            var email = Console.ReadLine();
            if (email == null)
                return;
            Console.Write("Password: ");
            var password = ReadPassword();

            var login = CallTcp(socket, "LOGIN", ("email", email), ("password", password));
            if (login == null)
                return;
            Print(login);
            if (login.Ok)
                break;
        }

        PrintTcpHelp();
        foreach (var (command, args) in ReadCommands())
        {
            if (command == "HELP")
            {
                PrintTcpHelp();
                continue;
            }

            var response = CallTcp(socket, command, args);
            if (response == null)
                break;
            Print(response);

            if (command == "QUIT")
                break;
        }
    }

    // Sends one request and waits for the answer. Returns null if the connection is gone.
    private static Response? CallTcp(MySocket socket, string command, params (string Key, string Value)[] args)
    {
        try
        {
            Protocol.Send(socket, new Request(command, args.ToDictionary(a => a.Key, a => a.Value)));
            var response = Protocol.Receive<Response>(socket);
            if (response == null)
                Console.WriteLine("The server closed the connection.");
            return response;
        }
        catch (MySocketException ex)
        {
            Console.WriteLine("Connection error: " + ex.Message);
            return null;
        }
    }

    // ==================== UDP ====================

    private static void RunUdp(string ip, int port)
    {
        using var socket = new MySocket(SocketProtocol.Udp);
        socket.SetReceiveTimeout(UdpTimeoutMs);
        Console.WriteLine("UDP is connectionless: nothing is opened in advance.");
        Console.WriteLine($"Every command is sent as one datagram to {ip}:{port}, and we wait up to {UdpTimeoutMs / 1000} seconds for an answer.");

        PrintUdpHelp();
        foreach (var (command, args) in ReadCommands())
        {
            if (command == "HELP")
            {
                PrintUdpHelp();
                continue;
            }
            if (command == "QUIT")
                break; // nothing to close on the server - UDP has no connection

            try
            {
                Protocol.SendDatagram(socket, new Request(command, args.ToDictionary(a => a.Key, a => a.Value)), ip, port);
                var response = Protocol.ReceiveDatagram<Response>(socket, out var fromIp, out var fromPort);
                Console.WriteLine($"(answer from {fromIp}:{fromPort}, my socket is {socket.LocalEndPoint.Ip}:{socket.LocalEndPoint.Port} UDP)");
                if (response != null)
                    Print(response);
            }
            catch (MySocketException ex) when (ex.ErrorCode == 10060)
            {
                Console.WriteLine("[NO ANSWER] No datagram came back in time. UDP does not guarantee delivery,");
                Console.WriteLine("            so the request or the answer may have been lost - or the server is down.");
                Console.WriteLine();
            }
            catch (MySocketException ex) when (ex.ErrorCode == 10054)
            {
                Console.WriteLine("[NO ANSWER] Nothing is listening on that UDP port (Windows got 'port unreachable').");
                Console.WriteLine();
            }
            catch (MySocketException ex)
            {
                Console.WriteLine("[ERROR] " + ex.Message);
                Console.WriteLine();
            }
        }
    }

    // ==================== Shared ====================

    private static IEnumerable<(string Command, (string Key, string Value)[] Args)> ReadCommands()
    {
        while (true)
        {
            Console.Write("> ");
            var line = Console.ReadLine();
            if (line == null)
                yield break;

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
                continue;

            var command = parts[0].ToUpperInvariant();
            var args = command == "PACKETS" && parts.Length > 1
                ? new[] { ("count", parts[1]) }
                : Array.Empty<(string, string)>();
            yield return (command, args);
        }
    }

    private static string Ask(string question, string defaultValue, Func<string, bool> isValid)
    {
        while (true)
        {
            Console.Write($"{question} [{defaultValue}]: ");
            var answer = Console.ReadLine()?.Trim().TrimStart('﻿'); // ignore a byte-order mark from piped input
            if (string.IsNullOrEmpty(answer))
                return defaultValue;
            if (isValid(answer))
                return answer;
            Console.WriteLine("  Invalid value, try again.");
        }
    }

    private static bool IsValidIp(string ip) =>
        System.Net.IPAddress.TryParse(ip, out var address)
        && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
        && ip.Count(c => c == '.') == 3;

    private static void Print(Response response)
    {
        Console.WriteLine((response.Ok ? "[OK] " : "[ERROR] ") + response.Message);
        if (response.Data is { } data)
            Console.WriteLine(JsonSerializer.Serialize(data, PrintOptions));
        Console.WriteLine();
    }

    private static void PrintTcpHelp()
    {
        Console.WriteLine("""

            TCP commands:
              INFO          IP, port and protocol of this connection
              PING          check the connection
              WHOAMI        who is logged in
              STATUS        live capture status
              STATS         packet count per protocol (your last session)
              PACKETS [n]   your last n packets (default 10)
              USERS         list users (admin only)
              LOGOUT        log out
              QUIT          close the connection
            """);
    }

    private static void PrintUdpHelp()
    {
        Console.WriteLine("""

            UDP commands (no login over UDP):
              INFO          IP, port and protocol as the server sees them
              PING          check that the server answers
              STATUS        live capture status
              QUIT          exit
            """);
    }

    // Reads the password without showing it on the screen
    private static string ReadPassword()
    {
        if (Console.IsInputRedirected)
            return Console.ReadLine() ?? "";

        var password = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
                break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password.Length--;
                    Console.Write("\b \b");
                }
                continue;
            }
            if (!char.IsControl(key.KeyChar))
            {
                password.Append(key.KeyChar);
                Console.Write('*');
            }
        }
        Console.WriteLine();
        return password.ToString();
    }
}
