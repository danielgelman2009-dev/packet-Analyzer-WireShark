using Microsoft.Data.Sqlite;

namespace packet_Analyzer_WireShark_;

public static class DatabaseManager
{
    public const string FileName = "DATA.GRIP";

    // There is no built-in admin: registering on the site always creates a regular user.
    // The first admin is created on the server computer itself with:  dotnet run -- create-admin  (AdminSetup.cs)

    // The database lives in the project folder (next to the .csproj), not in bin\,
    // so the app and DataGrip always work on the same file.
    public static string DbPath { get; } = Path.Combine(FindProjectDir(), FileName);

    public static string ConnectionString => $"Data Source={DbPath}";

    public static SqliteConnection Open()
    {
        var conn = new SqliteConnection(ConnectionString);
        conn.Open();
        return conn;
    }

    public static void Initialize()
    {
        using var conn = Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;

            CREATE TABLE IF NOT EXISTS capture_sessions (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      INTEGER NOT NULL REFERENCES users(id),
                device       TEXT    NOT NULL,
                filter       TEXT,
                started_at   TEXT    NOT NULL,
                stopped_at   TEXT,
                packet_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS packets (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                captured_at TEXT    NOT NULL,
                src_ip      TEXT,
                dst_ip      TEXT,
                src_port    INTEGER,
                dst_port    INTEGER,
                protocol    TEXT,
                length      INTEGER,
                raw_data    BLOB
            );

            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name     TEXT    NOT NULL,
                email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
                phone         TEXT,
                password_hash TEXT    NOT NULL,
                created_at    TEXT    NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();

        // Columns added after the packets table was first created
        EnsureColumn(conn, "packets", "session_id", "INTEGER REFERENCES capture_sessions(id)");
        EnsureColumn(conn, "packets", "info", "TEXT");
        EnsureColumn(conn, "users", "role", "TEXT NOT NULL DEFAULT 'user'");
        EnsureColumn(conn, "users", "last_login_at", "TEXT");
        EnsureColumn(conn, "capture_sessions", "note", "TEXT");
        // 1 = an admin approved this user to capture. Given once and kept until an admin takes it back.
        // New users start without it (0); admins can always capture, whatever this column says.
        EnsureColumn(conn, "users", "can_capture", "INTEGER NOT NULL DEFAULT 0");

        cmd.CommandText = """
            CREATE INDEX IF NOT EXISTS ix_packets_session ON packets(session_id, id);
            CREATE INDEX IF NOT EXISTS ix_sessions_user ON capture_sessions(user_id);
            """;
        cmd.ExecuteNonQuery();
    }

    public static long CountAdmins()
    {
        using var conn = Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM users WHERE role = 'admin'";
        return (long)cmd.ExecuteScalar()!;
    }

    // May this user start a capture? An admin always may; a regular user only after an admin approved them.
    // Read from the database every time (not from the login cookie), so a change by the admin applies at once.
    public static bool CanCapture(long userId)
    {
        using var conn = Open();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT role = 'admin' OR can_capture = 1 FROM users WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", userId);
        return cmd.ExecuteScalar() is long allowed && allowed == 1;
    }

    // Deletes capture sessions matching whereClause together with their packets, in one transaction
    public static void DeleteSessions(SqliteConnection conn, string whereClause, Action<SqliteCommand> bind)
    {
        using var tx = conn.BeginTransaction();
        var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            DELETE FROM packets WHERE session_id IN (SELECT id FROM capture_sessions WHERE {whereClause});
            DELETE FROM capture_sessions WHERE {whereClause};
            """;
        bind(cmd);
        cmd.ExecuteNonQuery();
        tx.Commit();
    }

    private static void EnsureColumn(SqliteConnection conn, string table, string column, string definition)
    {
        var check = conn.CreateCommand();
        check.CommandText = $"SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = $col";
        check.Parameters.AddWithValue("$col", column);
        if ((long)check.ExecuteScalar()! > 0)
            return;

        var alter = conn.CreateCommand();
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {column} {definition}";
        alter.ExecuteNonQuery();
    }

    private static string FindProjectDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && dir.GetFiles("*.csproj").Length == 0)
            dir = dir.Parent;
        return dir?.FullName ?? AppContext.BaseDirectory;
    }
}
