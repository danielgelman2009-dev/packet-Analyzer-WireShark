using System.Threading.Channels;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace packet_Analyzer_WireShark_;

public record CapturedPacket(
    long SessionId, DateTime Time, string? SrcIp, string? DstIp, int? SrcPort, int? DstPort,
    string Protocol, int Length, string Info, byte[] Raw);

public record DeviceInfo(string Name, string DisplayName, string? Address);

public record CaptureStatus(bool Running, long? SessionId, long? OwnerId, string? Device, long Captured, long Dropped);

// Captures packets with SharpPcap (requires Npcap on Windows) and writes them to DATA.GRIP.
// The capture thread only parses and enqueues; a background loop does the database writes in batches.
public sealed class CaptureService : BackgroundService
{
    private const int BatchSize = 500;

    private readonly Channel<CapturedPacket> _queue =
        Channel.CreateBounded<CapturedPacket>(new BoundedChannelOptions(20_000) { SingleReader = true });
    private readonly ILogger<CaptureService> _logger;
    private readonly object _lock = new();

    private ILiveDevice? _device;
    private PacketArrivalEventHandler? _handler;
    private long? _sessionId;
    private long? _ownerId;
    private string? _deviceName;
    private long _captured;
    private long _dropped;

    public CaptureService(ILogger<CaptureService> logger) => _logger = logger;

    public CaptureStatus Status
    {
        get
        {
            lock (_lock)
                return new CaptureStatus(_device != null, _sessionId, _ownerId, _deviceName,
                    Interlocked.Read(ref _captured), Interlocked.Read(ref _dropped));
        }
    }

    // Throws if Npcap is not installed.
    public static List<DeviceInfo> GetDevices()
    {
        return CaptureDeviceList.Instance.Select(d =>
        {
            var iface = (d as LibPcapLiveDevice)?.Interface;
            var address = iface?.Addresses
                .Select(a => a.Addr?.ipAddress)
                .FirstOrDefault(ip => ip?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                ?.ToString();
            var display = iface?.FriendlyName ?? d.Description ?? d.Name;
            return new DeviceInfo(d.Name, display, address);
        }).ToList();
    }

    public long Start(string deviceName, string? filter, long userId)
    {
        lock (_lock)
        {
            if (_device != null)
                throw new InvalidOperationException("הלכידה כבר פועלת");

            var device = CaptureDeviceList.Instance.FirstOrDefault(d => d.Name == deviceName)
                ?? throw new InvalidOperationException("כרטיס הרשת לא נמצא");

            device.Open(DeviceModes.Promiscuous, 1000);
            try
            {
                if (!string.IsNullOrWhiteSpace(filter))
                    device.Filter = filter.Trim();
            }
            catch (Exception ex)
            {
                device.Close();
                throw new InvalidOperationException("פילטר לא תקין: " + ex.Message);
            }

            var sessionId = CreateSession(userId, deviceName, filter);
            _handler = (_, e) => OnPacketArrival(sessionId, e);
            device.OnPacketArrival += _handler;

            Interlocked.Exchange(ref _captured, 0);
            Interlocked.Exchange(ref _dropped, 0);
            _sessionId = sessionId;
            _ownerId = userId;
            _deviceName = deviceName;
            _device = device;

            device.StartCapture();
            return sessionId;
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            if (_device == null)
                return;

            try
            {
                _device.StopCapture();
            }
            finally
            {
                _device.OnPacketArrival -= _handler;
                _device.Close();
                _device = null;
                _handler = null;
            }

            using var conn = DatabaseManager.Open();
            var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE capture_sessions SET stopped_at = $t, packet_count = $n WHERE id = $id";
            cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("o"));
            cmd.Parameters.AddWithValue("$n", Interlocked.Read(ref _captured));
            cmd.Parameters.AddWithValue("$id", _sessionId);
            cmd.ExecuteNonQuery();
        }
    }

    private static long CreateSession(long userId, string device, string? filter)
    {
        using var conn = DatabaseManager.Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO capture_sessions (user_id, device, filter, started_at)
            VALUES ($user, $device, $filter, $t);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$user", userId);
        cmd.Parameters.AddWithValue("$device", device);
        cmd.Parameters.AddWithValue("$filter", string.IsNullOrWhiteSpace(filter) ? DBNull.Value : filter.Trim());
        cmd.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("o"));
        return (long)cmd.ExecuteScalar()!;
    }

    private void OnPacketArrival(long sessionId, PacketCapture e)
    {
        var raw = e.GetPacket();
        var parsed = PacketParser.Parse(raw.LinkLayerType, raw.Data);
        var packet = new CapturedPacket(sessionId, raw.Timeval.Date, parsed.SrcIp, parsed.DstIp,
            parsed.SrcPort, parsed.DstPort, parsed.Protocol, raw.Data.Length, parsed.Info, raw.Data);

        if (_queue.Writer.TryWrite(packet))
            Interlocked.Increment(ref _captured);
        else
            Interlocked.Increment(ref _dropped);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var batch = new List<CapturedPacket>(BatchSize);
        while (await _queue.Reader.WaitToReadAsync(stoppingToken))
        {
            while (batch.Count < BatchSize && _queue.Reader.TryRead(out var p))
                batch.Add(p);

            try
            {
                SaveBatch(batch);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to save {Count} packets", batch.Count);
            }
            batch.Clear();

            await Task.Delay(200, stoppingToken);
        }
    }

    private static void SaveBatch(List<CapturedPacket> batch)
    {
        using var conn = DatabaseManager.Open();
        using var tx = conn.BeginTransaction();
        var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO packets (session_id, captured_at, src_ip, dst_ip, src_port, dst_port, protocol, length, info, raw_data)
            VALUES ($s, $t, $src, $dst, $sp, $dp, $proto, $len, $info, $raw)
            """;
        var pSession = cmd.Parameters.Add("$s", Microsoft.Data.Sqlite.SqliteType.Integer);
        var pTime = cmd.Parameters.Add("$t", Microsoft.Data.Sqlite.SqliteType.Text);
        var pSrc = cmd.Parameters.Add("$src", Microsoft.Data.Sqlite.SqliteType.Text);
        var pDst = cmd.Parameters.Add("$dst", Microsoft.Data.Sqlite.SqliteType.Text);
        var pSp = cmd.Parameters.Add("$sp", Microsoft.Data.Sqlite.SqliteType.Integer);
        var pDp = cmd.Parameters.Add("$dp", Microsoft.Data.Sqlite.SqliteType.Integer);
        var pProto = cmd.Parameters.Add("$proto", Microsoft.Data.Sqlite.SqliteType.Text);
        var pLen = cmd.Parameters.Add("$len", Microsoft.Data.Sqlite.SqliteType.Integer);
        var pInfo = cmd.Parameters.Add("$info", Microsoft.Data.Sqlite.SqliteType.Text);
        var pRaw = cmd.Parameters.Add("$raw", Microsoft.Data.Sqlite.SqliteType.Blob);

        foreach (var p in batch)
        {
            pSession.Value = p.SessionId;
            pTime.Value = p.Time.ToString("o");
            pSrc.Value = (object?)p.SrcIp ?? DBNull.Value;
            pDst.Value = (object?)p.DstIp ?? DBNull.Value;
            pSp.Value = (object?)p.SrcPort ?? DBNull.Value;
            pDp.Value = (object?)p.DstPort ?? DBNull.Value;
            pProto.Value = p.Protocol;
            pLen.Value = p.Length;
            pInfo.Value = p.Info;
            pRaw.Value = p.Raw;
            cmd.ExecuteNonQuery();
        }
        tx.Commit();
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        Stop();
        await base.StopAsync(cancellationToken);
    }
}
