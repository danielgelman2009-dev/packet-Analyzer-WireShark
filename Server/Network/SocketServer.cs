using System.Collections.Concurrent;
using System.Text.Json;

namespace packet_Analyzer_WireShark_.Network;

// Socket server built on MySocket. Runs inside the web server process, next to the website.
// It listens on two endpoints (IP : Port : Protocol):
//
//   127.0.0.1 : 5050 : TCP  - full service; each client gets its own thread and must LOGIN
//   127.0.0.1 : 5051 : UDP  - quick connectionless queries (PING, STATUS, INFO), no login
//
// (UDP 5050 is taken on Windows by the built-in "Connected Devices Platform" service, so UDP uses 5051.)
public sealed class SocketServer : BackgroundService
{
    public const string Host = "127.0.0.1";   // IP
    public const int TcpPort = 5050;           // Port for TCP
    public const int UdpPort = 5051;           // Port for UDP

    private readonly CaptureService _capture;
    private readonly LoginGuard _loginGuard; // the same object the website uses - wrong passwords count together
    private readonly ILogger<SocketServer> _logger;
    private readonly ConcurrentDictionary<MySocket, byte> _clients = new();
    private MySocket? _listener;
    private MySocket? _udp;
    private volatile bool _stopping;

    public SocketServer(CaptureService capture, LoginGuard loginGuard, ILogger<SocketServer> logger)
    {
        _capture = capture;
        _loginGuard = loginGuard;
        _logger = logger;
    }

    // accept() and recvfrom() block, so each loop runs on its own long-running thread
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => Task.WhenAll(
        Task.Factory.StartNew(AcceptLoop, stoppingToken, TaskCreationOptions.LongRunning, TaskScheduler.Default),
        Task.Factory.StartNew(UdpLoop, stoppingToken, TaskCreationOptions.LongRunning, TaskScheduler.Default));

    // ==================== TCP ====================

    private void AcceptLoop()
    {
        try
        {
            _listener = new MySocket(SocketProtocol.Tcp);
            _listener.Bind(Host, TcpPort);
            _listener.Listen();
            _logger.LogInformation("Socket server listening on {Endpoint}", _listener);
        }
        catch (Exception ex)
        {
            // The website keeps working even if the socket server can't start
            _logger.LogError(ex, "Socket server could not start");
            return;
        }

        while (!_stopping)
        {
            MySocket client;
            try
            {
                client = _listener.Accept();
            }
            catch (MySocketException ex)
            {
                if (_stopping || ex.ErrorCode is 10004 or 10038)
                    break;
                _logger.LogWarning(ex, "accept failed");
                continue;
            }

            _clients[client] = 0;
            new Thread(() => HandleClient(client)) { IsBackground = true, Name = "socket client " + client.RemoteAddress }.Start();
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _stopping = true;
        _listener?.Close();          // makes the blocking Accept() return
        _udp?.Close();               // makes the blocking ReceiveFrom() return
        foreach (var client in _clients.Keys)
            client.Close();          // makes blocking Receive() calls return
        await base.StopAsync(cancellationToken);
    }

    // ==================== UDP ====================

    // No connections and no threads per client: every datagram carries the sender's IP and port,
    // and the answer is sent straight back to that address.
    private void UdpLoop()
    {
        try
        {
            _udp = new MySocket(SocketProtocol.Udp);
            _udp.Bind(Host, UdpPort);
            _logger.LogInformation("Socket server listening on {Endpoint}", _udp);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "UDP socket server could not start");
            return;
        }

        while (!_stopping)
        {
            Request? request;
            string fromIp;
            int fromPort;
            try
            {
                request = Protocol.ReceiveDatagram<Request>(_udp, out fromIp, out fromPort);
            }
            catch (MySocketException ex)
            {
                if (_stopping || ex.ErrorCode is 10004 or 10038)
                    break;
                // 10054 here means an earlier answer couldn't be delivered (the client is gone) - ignore it
                continue;
            }
            catch (JsonException)
            {
                continue; // a datagram that isn't in our protocol
            }
            if (request == null)
                continue;

            _logger.LogInformation("UDP {Command} from {Ip}:{Port}", request.Command, fromIp, fromPort);
            try
            {
                var response = HandleUdpRequest(request, fromIp, fromPort);
                Protocol.SendDatagram(_udp, response, fromIp, fromPort);
            }
            catch (MySocketException ex)
            {
                _logger.LogInformation("UDP answer to {Ip}:{Port} failed: {Error}", fromIp, fromPort, ex.Message);
            }
            catch (Exception ex)
            {
                // A bad datagram must never stop the UDP loop (or crash the process)
                _logger.LogError(ex, "UDP request from {Ip}:{Port} failed", fromIp, fromPort);
            }
        }
    }

    private Response HandleUdpRequest(Request request, string clientIp, int clientPort)
    {
        switch ((request.Command ?? "").Trim().ToUpperInvariant())
        {
            case "PING":
                return Protocol.Ok("PONG");
            case "STATUS":
                return Protocol.Ok("Capture status", _capture.Status);
            case "INFO":
                return Protocol.Ok("Connection info", ConnectionInfo("UDP", clientIp, clientPort));
            default:
                return Protocol.Error("Over UDP only PING, STATUS and INFO are available (no login over UDP). Use TCP for everything else.");
        }
    }

    private static object ConnectionInfo(string protocol, string clientIp, int clientPort) => new
    {
        protocol,
        clientIp,
        clientPort,
        serverIp = Host,
        serverPort = protocol == "TCP" ? TcpPort : UdpPort,
    };

    // ==================== One TCP client ====================

    private void HandleClient(MySocket client)
    {
        var session = new ClientSession();
        _logger.LogInformation("TCP client connected: {Endpoint}", client);
        try
        {
            while (true)
            {
                var request = Protocol.Receive<Request>(client);
                if (request == null)
                    break; // client closed the connection

                Response response;
                try
                {
                    response = HandleRequest(request, session, client);
                }
                catch (Exception ex)
                {
                    // An unexpected error in one request (bad input, database error...) is logged and answered
                    // with a general error. The client stays connected and gets no internal details.
                    _logger.LogError(ex, "TCP request {Command} from {Remote} failed", request.Command, client.RemoteAddress);
                    response = Protocol.Error("Server error while handling the request");
                }
                Protocol.Send(client, response);

                if (string.Equals(request.Command, "QUIT", StringComparison.OrdinalIgnoreCase))
                    break;

                // Too many wrong passwords on this one connection (even if each try used a different email)
                if (session.FailedLogins >= LoginGuard.MaxFailures)
                {
                    _logger.LogWarning("TCP client {Remote} disconnected after {Count} failed logins",
                        client.RemoteAddress, session.FailedLogins);
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is MySocketException or InvalidDataException or JsonException)
        {
            if (!_stopping)
                _logger.LogInformation("TCP client {Remote} dropped: {Error}", client.RemoteAddress, ex.Message);
        }
        catch (Exception ex)
        {
            // Safety net: an exception that escapes a thread would end the whole process (website included).
            // Here it only disconnects this one client.
            _logger.LogError(ex, "TCP client {Remote} disconnected after an unexpected error", client.RemoteAddress);
        }
        finally
        {
            client.Close();
            _clients.TryRemove(client, out _);
            _logger.LogInformation("TCP client disconnected: {Remote}", client.RemoteAddress);
        }
    }

    private Response HandleRequest(Request request, ClientSession session, MySocket client)
    {
        // A missing argument AND an argument sent as null ({"email": null}) both become ""
        string Arg(string name) =>
            request.Args != null && request.Args.TryGetValue(name, out var value) ? value ?? "" : "";

        var command = (request.Command ?? "").Trim().ToUpperInvariant();

        // Commands that work without logging in
        switch (command)
        {
            case "PING":
                return Protocol.Ok("PONG");
            case "INFO":
                return Protocol.Ok("Connection info", ConnectionInfo("TCP", client.RemoteIp, client.RemotePort));
            case "LOGIN":
                return Login(Arg("email"), Arg("password"), session);
            case "QUIT":
                return Protocol.Ok("Bye");
        }

        if (session.UserId == null)
            return Protocol.Error("Please LOGIN first");

        // Re-read the user every time, like the website does, so a deleted user
        // or a role change made by the admin applies immediately
        var user = LoadUser(session.UserId.Value);
        if (user == null)
        {
            session.UserId = null;
            return Protocol.Error("Your user no longer exists. Please LOGIN again.");
        }

        switch (command)
        {
            case "WHOAMI":
                return Protocol.Ok("Logged in", user);

            case "LOGOUT":
                session.UserId = null;
                return Protocol.Ok("Logged out");

            case "STATUS":
                return Protocol.Ok("Capture status", _capture.Status);

            case "STATS":
                return Stats(user.Id);

            case "PACKETS":
                var count = int.TryParse(Arg("count"), out var n) ? Math.Clamp(n, 1, 100) : 10;
                return Packets(user.Id, count);

            case "USERS":
                if (user.Role != "admin")
                    return Protocol.Error("Only an admin can list users");
                return Users();

            default:
                return Protocol.Error($"Unknown command '{request.Command}'. Type HELP for the list of commands.");
        }
    }

    // ==================== Commands ====================

    private Response Login(string email, string password, ClientSession session)
    {
        // Check the input before touching the database
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrEmpty(password))
            return Protocol.Error("LOGIN needs an email and a password");
        email = email.Trim();

        // Too many wrong passwords for this email lately (here or on the website) - don't even check the password
        var locked = _loginGuard.LockedFor(email);
        if (locked != null)
        {
            session.FailedLogins++;
            return LoginFailed(LockedMessage(locked.Value), session);
        }

        using var conn = DatabaseManager.Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, full_name, role, password_hash FROM users WHERE email = $email";
        cmd.Parameters.AddWithValue("$email", email);
        using var r = cmd.ExecuteReader();
        if (!r.Read() || !PasswordHasher.Verify(password, r.GetString(3)))
        {
            session.FailedLogins++;
            var message = _loginGuard.RecordFailure(email) ? LockedMessage(LoginGuard.LockDuration) : "Wrong email or password";
            return LoginFailed(message, session);
        }

        _loginGuard.RecordSuccess(email);
        session.UserId = r.GetInt64(0);
        return Protocol.Ok($"Welcome {r.GetString(1)}", new { fullName = r.GetString(1), role = r.GetString(2) });
    }

    private static string LockedMessage(TimeSpan left) =>
        $"Too many wrong passwords for this email. Try again in {Math.Ceiling(left.TotalMinutes)} minutes.";

    // On the last allowed failure the client is told that the connection is about to close (HandleClient closes it)
    private static Response LoginFailed(string message, ClientSession session) =>
        Protocol.Error(session.FailedLogins >= LoginGuard.MaxFailures
            ? message + " Too many failed logins on this connection - disconnecting."
            : message);

    private static Response Stats(long userId)
    {
        using var conn = DatabaseManager.Open();
        var session = LatestSessionId(conn, userId);
        if (session == null)
            return Protocol.Ok("You have no capture sessions yet", new { sessionId = (long?)null, total = 0 });

        var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT protocol, COUNT(*) FROM packets WHERE session_id = $s
            GROUP BY protocol ORDER BY COUNT(*) DESC
            """;
        cmd.Parameters.AddWithValue("$s", session);
        var protocols = new Dictionary<string, long>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            protocols[r.IsDBNull(0) ? "?" : r.GetString(0)] = r.GetInt64(1);

        return Protocol.Ok($"Statistics for session #{session}",
            new { sessionId = session, total = protocols.Values.Sum(), protocols });
    }

    private static Response Packets(long userId, int count)
    {
        using var conn = DatabaseManager.Open();
        var session = LatestSessionId(conn, userId);
        if (session == null)
            return Protocol.Ok("You have no capture sessions yet", Array.Empty<object>());

        var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, captured_at, src_ip, src_port, dst_ip, dst_port, protocol, length, info
            FROM packets WHERE session_id = $s ORDER BY id DESC LIMIT $n
            """;
        cmd.Parameters.AddWithValue("$s", session);
        cmd.Parameters.AddWithValue("$n", count);
        var packets = new List<object>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            packets.Add(new
            {
                id = r.GetInt64(0),
                time = r.GetString(1),
                source = Endpoint(r, 2, 3),
                destination = Endpoint(r, 4, 5),
                protocol = r.IsDBNull(6) ? null : r.GetString(6),
                length = r.IsDBNull(7) ? 0 : r.GetInt32(7),
                info = r.IsDBNull(8) ? null : r.GetString(8),
            });
        }
        return Protocol.Ok($"Last {packets.Count} packets of session #{session}", packets);
    }

    private static Response Users()
    {
        using var conn = DatabaseManager.Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, full_name, email, role FROM users ORDER BY id";
        var users = new List<object>();
        using var r = cmd.ExecuteReader();
        while (r.Read())
            users.Add(new { id = r.GetInt64(0), fullName = r.GetString(1), email = r.GetString(2), role = r.GetString(3) });
        return Protocol.Ok($"{users.Count} users", users);
    }

    // ==================== Helpers ====================

    private sealed class ClientSession
    {
        public long? UserId { get; set; }
        public int FailedLogins { get; set; } // wrong passwords on this connection
    }

    private sealed record SocketUser(long Id, string FullName, string Email, string Role);

    private static SocketUser? LoadUser(long id)
    {
        using var conn = DatabaseManager.Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, full_name, email, role FROM users WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        using var r = cmd.ExecuteReader();
        return r.Read() ? new SocketUser(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3)) : null;
    }

    private static long? LatestSessionId(Microsoft.Data.Sqlite.SqliteConnection conn, long userId)
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT MAX(id) FROM capture_sessions WHERE user_id = $u";
        cmd.Parameters.AddWithValue("$u", userId);
        return cmd.ExecuteScalar() is long id ? id : null;
    }

    private static string? Endpoint(Microsoft.Data.Sqlite.SqliteDataReader r, int ipColumn, int portColumn)
    {
        if (r.IsDBNull(ipColumn))
            return null;
        return r.IsDBNull(portColumn) ? r.GetString(ipColumn) : $"{r.GetString(ipColumn)}:{r.GetInt32(portColumn)}";
    }
}
