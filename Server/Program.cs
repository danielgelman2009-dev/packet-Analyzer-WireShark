using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.FileProviders;
using packet_Analyzer_WireShark_;
using packet_Analyzer_WireShark_.Network;

// "dotnet run -- client" starts the socket client instead of the server
if (args.Length > 0 && args[0].Equals("client", StringComparison.OrdinalIgnoreCase))
{
    SocketClient.Run(args.Length > 1 ? args[1] : SocketServer.Host);
    return;
}

// "dotnet run -- create-admin" creates the first admin (or promotes a user) - see AdminSetup.cs
if (args.Length > 0 && args[0].Equals("create-admin", StringComparison.OrdinalIgnoreCase))
{
    Environment.ExitCode = AdminSetup.Run();
    return;
}

DatabaseManager.Initialize();

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls("http://localhost:5000");
// Secrets (the site's email password) live outside the project folder - see EmailService.cs
builder.Configuration.AddUserSecrets<Program>(optional: true);

// How long a login lasts - the login sets one of these, by the "remember me" box (see /api/login)
var rememberMeFor = TimeSpan.FromDays(30);
var sessionIdleLimit = TimeSpan.FromMinutes(30);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "pa_auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.ExpireTimeSpan = sessionIdleLimit;  // only used if a login does not set its own time
        options.SlidingExpiration = true;           // using the site moves the end time forward
        // API calls get 401/403 instead of a redirect to a login page
        options.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return Task.CompletedTask;
        };
        options.Events.OnRedirectToAccessDenied = ctx =>
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            return Task.CompletedTask;
        };
        // Re-read the user on every request, so a deleted user is logged out
        // and a role change by the admin applies immediately
        options.Events.OnValidatePrincipal = async ctx =>
        {
            var id = ctx.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
            var user = id == null ? null : LoadUser(long.Parse(id));
            if (user == null)
            {
                ctx.RejectPrincipal();
                await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                return;
            }
            ctx.ReplacePrincipal(CreatePrincipal(user));
        };
    });
builder.Services.AddAuthorization(options =>
    options.AddPolicy("Admin", policy => policy.RequireRole("admin")));

builder.Services.AddSingleton<CaptureService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<CaptureService>());
builder.Services.AddHostedService<SocketServer>();
builder.Services.AddSingleton<EmailService>();
// One guard for the website AND the socket server, so wrong passwords are counted together
builder.Services.AddSingleton<LoginGuard>();

var app = builder.Build();
app.Services.GetRequiredService<EmailService>(); // logs at startup whether email is configured
if (DatabaseManager.CountAdmins() == 0)
    app.Logger.LogWarning("There is no admin yet. Create one on this computer with CreateAdmin.bat (dotnet run -- create-admin).");

app.UseAuthentication();
app.UseAuthorization();

// Dashboard.html is only for logged-in users, Admin.html only for admins
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;
    var loggedIn = ctx.User.Identity?.IsAuthenticated == true;

    if (path.StartsWithSegments("/Dashboard.html", StringComparison.OrdinalIgnoreCase) && !loggedIn)
    {
        ctx.Response.Redirect("/Main.html");
        return;
    }
    if (path.StartsWithSegments("/Admin.html", StringComparison.OrdinalIgnoreCase) && !ctx.User.IsInRole("admin"))
    {
        ctx.Response.Redirect(loggedIn ? "/Dashboard.html" : "/Main.html");
        return;
    }
    await next();
});

// Serve the client's pages from Client/Web; "/" opens Main.html.
// Only .html and .css files are served, so DATA.GRIP and the source code can't be downloaded.
var pages = new PhysicalFileProvider(Path.Combine(app.Environment.ContentRootPath, "Client", "Web"));
var htmlOnly = new FileExtensionContentTypeProvider();
htmlOnly.Mappings.Clear();
htmlOnly.Mappings[".html"] = "text/html";
htmlOnly.Mappings[".css"] = "text/css";

app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = pages, DefaultFileNames = { "Main.html" } });
app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = pages,
    ContentTypeProvider = htmlOnly,
    // Make the browser check for a newer version every time (it gets a quick 304 if nothing changed),
    // so a page that was updated never shows up stale from the browser cache
    OnPrepareResponse = ctx => ctx.Context.Response.Headers.CacheControl = "no-cache",
});

// ==================== Users ====================

app.MapPost("/api/register", (RegisterRequest req, EmailService mailer) =>
{
    if (string.IsNullOrWhiteSpace(req.FullName) || string.IsNullOrWhiteSpace(req.Email))
        return Results.BadRequest(new { message = "אנא מלא את כל השדות" });
    if (req.Password is null || req.Password.Length < 6)
        return Results.BadRequest(new { message = "סיסמה חייבת להכיל לפחות 6 תווים" });

    var email = req.Email.Trim();
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    // Registering on the site ALWAYS creates a regular user. An admin is made only by another admin
    // (admin panel) or on the server computer itself (dotnet run -- create-admin).
    cmd.CommandText = """
        INSERT INTO users (full_name, email, phone, password_hash, created_at, role)
        VALUES ($name, $email, $phone, $hash, $created, 'user')
        """;
    cmd.Parameters.AddWithValue("$name", req.FullName.Trim());
    cmd.Parameters.AddWithValue("$email", email);
    cmd.Parameters.AddWithValue("$phone", string.IsNullOrWhiteSpace(req.Phone) ? DBNull.Value : req.Phone.Trim());
    cmd.Parameters.AddWithValue("$hash", PasswordHasher.Hash(req.Password));
    cmd.Parameters.AddWithValue("$created", DateTime.UtcNow.ToString("o"));

    try
    {
        cmd.ExecuteNonQuery();
    }
    catch (SqliteException ex) when (ex.SqliteErrorCode == 19) // UNIQUE constraint
    {
        return Results.Conflict(new { message = "כתובת הדוא״ל כבר רשומה במערכת" });
    }

    mailer.SendWelcomeInBackground(email, req.FullName.Trim());
    return Results.Ok(new { message = "ההרשמה בוצעה בהצלחה" });
});

app.MapPost("/api/login", async (LoginRequest req, HttpContext ctx, LoginGuard guard) =>
{
    var email = (req.Email ?? "").Trim();

    // Too many wrong passwords for this email lately - refuse without even checking the password
    var locked = guard.LockedFor(email);
    if (locked != null)
        return LockedResult(locked.Value);

    long id;
    using (var conn = DatabaseManager.Open())
    {
        var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, password_hash FROM users WHERE email = $email";
        cmd.Parameters.AddWithValue("$email", email);

        using var reader = cmd.ExecuteReader();
        if (!reader.Read() || !PasswordHasher.Verify(req.Password ?? "", reader.GetString(1)))
        {
            // This wrong password may be the one that locks the email
            return guard.RecordFailure(email)
                ? LockedResult(LoginGuard.LockDuration)
                : Results.Json(new { message = "כתובת דוא״ל או סיסמה שגויה" }, statusCode: 401);
        }
        id = reader.GetInt64(0);
        reader.Close();
        guard.RecordSuccess(email);

        var touch = conn.CreateCommand();
        touch.CommandText = "UPDATE users SET last_login_at = $t WHERE id = $id";
        touch.Parameters.AddWithValue("$t", DateTime.UtcNow.ToString("o"));
        touch.Parameters.AddWithValue("$id", id);
        touch.ExecuteNonQuery();
    }

    var user = LoadUser(id)!;
    // "Remember me" checked: a cookie saved on the computer for 30 days, so closing the browser
    // or restarting the computer does not log out.
    // Not checked: a cookie that the browser forgets when it closes. Edge often keeps running in the
    // background after its window is closed (and then keeps that cookie), so the login also ends
    // after 30 minutes without using the site. Every request moves that time forward (SlidingExpiration),
    // so someone who is using the site (or has the dashboard open) is not logged out.
    var loginFor = req.RememberMe ? rememberMeFor : sessionIdleLimit;
    await ctx.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, CreatePrincipal(user),
        new AuthenticationProperties { IsPersistent = req.RememberMe, ExpiresUtc = DateTimeOffset.UtcNow.Add(loginFor) });

    return Results.Ok(new { message = "התחברת בהצלחה", fullName = user.FullName, role = user.Role });
});

app.MapPost("/api/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok();
});

app.MapGet("/api/me", (ClaimsPrincipal user) => Results.Ok(new
{
    id = UserId(user),
    fullName = user.FindFirstValue(ClaimTypes.Name),
    email = user.FindFirstValue(ClaimTypes.Email),
    role = user.FindFirstValue(ClaimTypes.Role),
    canCapture = DatabaseManager.CanCapture(UserId(user)), // the dashboard disables "start capture" without it
})).RequireAuthorization();

// ==================== Capture ====================

app.MapGet("/api/capture/devices", () =>
{
    try
    {
        return Results.Ok(CaptureService.GetDevices());
    }
    catch (Exception ex) when (ex is DllNotFoundException or TypeInitializationException or PlatformNotSupportedException)
    {
        return Results.Json(new { message = "Npcap לא מותקן במחשב. התקן אותו מ-npcap.com והפעל מחדש את השרת." },
            statusCode: StatusCodes.Status503ServiceUnavailable);
    }
}).RequireAuthorization();

app.MapGet("/api/capture/status", (CaptureService capture) => Results.Ok(capture.Status)).RequireAuthorization();

app.MapPost("/api/capture/start", (StartCaptureRequest req, CaptureService capture, ClaimsPrincipal user) =>
{
    // Capturing shows other people's traffic, so a regular user needs an admin's approval first (given once)
    if (!DatabaseManager.CanCapture(UserId(user)))
        return Results.Json(new { message = "אין לך הרשאה ללכוד. מנהל צריך לאשר אותך פעם אחת בפאנל הניהול." }, statusCode: 403);

    try
    {
        var sessionId = capture.Start(req.Device, req.Filter, UserId(user));
        return Results.Ok(new { sessionId });
    }
    catch (InvalidOperationException ex)
    {
        return Results.BadRequest(new { message = ex.Message });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { message = "לא ניתן להתחיל לכידה: " + ex.Message });
    }
}).RequireAuthorization();

// Only the user who started the capture (or an admin) can stop it
app.MapPost("/api/capture/stop", (CaptureService capture, ClaimsPrincipal user) =>
{
    var status = capture.Status;
    if (status.Running && status.OwnerId != UserId(user) && !user.IsInRole("admin"))
        return Results.Json(new { message = "רק מי שהפעיל את הלכידה או מנהל יכולים לעצור אותה" }, statusCode: 403);

    capture.Stop();
    return Results.Ok();
}).RequireAuthorization();

// ==================== Packets ====================

// The logged-in user's own capture sessions ("My captures" in the dashboard)
app.MapGet("/api/sessions", (ClaimsPrincipal user, CaptureService capture) =>
{
    var status = capture.Status;
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT id, device, filter, started_at, stopped_at, packet_count, note
        FROM capture_sessions WHERE user_id = $u
        ORDER BY id DESC
        """;
    cmd.Parameters.AddWithValue("$u", UserId(user));

    var sessions = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        var id = r.GetInt64(0);
        var running = status.Running && status.SessionId == id;
        sessions.Add(new
        {
            id,
            device = r.GetString(1),
            filter = r.IsDBNull(2) ? null : r.GetString(2),
            startedAt = r.GetString(3),
            stoppedAt = r.IsDBNull(4) ? null : r.GetString(4),
            packets = running ? status.Captured : r.GetInt64(5),
            note = r.IsDBNull(6) ? null : r.GetString(6),
            running,
        });
    }
    return Results.Ok(sessions);
}).RequireAuthorization();

// The dashboard shows the user's latest capture session; afterId lets it poll only for new rows.
// Regular users can only see their own sessions, admins can see every session.
app.MapGet("/api/packets", (long? sessionId, long? afterId, string? protocol, int? limit, ClaimsPrincipal user) =>
{
    using var conn = DatabaseManager.Open();
    var session = sessionId ?? LatestSessionId(conn, UserId(user));
    if (session == null)
        return Results.Ok(new { sessionId = (long?)null, packets = Array.Empty<object>() });
    if (!CanAccessSession(conn, session.Value, user))
        return Results.Json(new { message = "אין לך הרשאה לסשן הזה" }, statusCode: 403);

    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT id, captured_at, src_ip, dst_ip, src_port, dst_port, protocol, length, info
        FROM packets
        WHERE session_id = $s AND id > $after AND ($proto = '' OR protocol = $proto)
        ORDER BY id DESC
        LIMIT $limit
        """;
    cmd.Parameters.AddWithValue("$s", session);
    cmd.Parameters.AddWithValue("$after", afterId ?? 0);
    cmd.Parameters.AddWithValue("$proto", protocol ?? "");
    cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit ?? 200, 1, 1000));

    var packets = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        packets.Add(new
        {
            id = r.GetInt64(0),
            time = r.GetString(1),
            srcIp = r.IsDBNull(2) ? null : r.GetString(2),
            dstIp = r.IsDBNull(3) ? null : r.GetString(3),
            srcPort = r.IsDBNull(4) ? (int?)null : r.GetInt32(4),
            dstPort = r.IsDBNull(5) ? (int?)null : r.GetInt32(5),
            protocol = r.IsDBNull(6) ? null : r.GetString(6),
            length = r.IsDBNull(7) ? 0 : r.GetInt32(7),
            info = r.IsDBNull(8) ? null : r.GetString(8),
        });
    }
    return Results.Ok(new { sessionId = session, packets });
}).RequireAuthorization();

app.MapGet("/api/packets/{id:long}", (long id, ClaimsPrincipal user) =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT protocol, info, raw_data, session_id FROM packets WHERE id = $id";
    cmd.Parameters.AddWithValue("$id", id);
    using var r = cmd.ExecuteReader();
    if (!r.Read())
        return Results.NotFound();
    if (r.IsDBNull(3) || !CanAccessSession(conn, r.GetInt64(3), user))
        return Results.Json(new { message = "אין לך הרשאה לפקטה הזו" }, statusCode: 403);

    return Results.Ok(new
    {
        id,
        protocol = r.IsDBNull(0) ? null : r.GetString(0),
        info = r.IsDBNull(1) ? null : r.GetString(1),
        raw = r.IsDBNull(2) ? Array.Empty<byte>() : (byte[])r.GetValue(2),
    });
}).RequireAuthorization();

app.MapGet("/api/stats", (long? sessionId, ClaimsPrincipal user) =>
{
    using var conn = DatabaseManager.Open();
    var session = sessionId ?? LatestSessionId(conn, UserId(user));
    if (session != null && !CanAccessSession(conn, session.Value, user))
        return Results.Json(new { message = "אין לך הרשאה לסשן הזה" }, statusCode: 403);

    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT protocol, COUNT(*), COALESCE(SUM(length), 0)
        FROM packets WHERE session_id = $s
        GROUP BY protocol ORDER BY COUNT(*) DESC
        """;
    cmd.Parameters.AddWithValue("$s", (object?)session ?? DBNull.Value);

    var protocols = new List<object>();
    long total = 0, bytes = 0;
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        var count = r.GetInt64(1);
        total += count;
        bytes += r.GetInt64(2);
        protocols.Add(new { protocol = r.IsDBNull(0) ? "?" : r.GetString(0), count });
    }
    return Results.Ok(new { sessionId = session, total, bytes, protocols });
}).RequireAuthorization();

// ==================== Admin ====================

var admin = app.MapGroup("/api/admin").RequireAuthorization("Admin");

admin.MapGet("/summary", () =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT (SELECT COUNT(*) FROM users),
               (SELECT COUNT(*) FROM users WHERE role = 'admin'),
               (SELECT COUNT(*) FROM capture_sessions),
               (SELECT COUNT(*) FROM packets)
        """;
    using var r = cmd.ExecuteReader();
    r.Read();
    return Results.Ok(new
    {
        users = r.GetInt64(0),
        admins = r.GetInt64(1),
        sessions = r.GetInt64(2),
        packets = r.GetInt64(3),
        dbBytes = new FileInfo(DatabaseManager.DbPath).Length,
    });
});

admin.MapGet("/users", () =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT u.id, u.full_name, u.email, u.phone, u.role, u.created_at,
               (SELECT COUNT(*) FROM capture_sessions s WHERE s.user_id = u.id),
               u.last_login_at, u.can_capture
        FROM users u
        ORDER BY u.id
        """;
    var users = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        users.Add(new
        {
            id = r.GetInt64(0),
            fullName = r.GetString(1),
            email = r.GetString(2),
            phone = r.IsDBNull(3) ? null : r.GetString(3),
            role = r.GetString(4),
            createdAt = r.GetString(5),
            sessions = r.GetInt64(6),
            lastLoginAt = r.IsDBNull(7) ? null : r.GetString(7),
            canCapture = r.GetInt64(8) == 1, // the admin's approval; admins can capture anyway
        });
    }
    return Results.Ok(users);
});

admin.MapPost("/users", (AdminUserRequest req) =>
{
    if (ValidateUser(req) is { } error)
        return Results.BadRequest(new { message = error });
    if (req.Password is null || req.Password.Length < 6)
        return Results.BadRequest(new { message = "סיסמה חייבת להכיל לפחות 6 תווים" });

    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        INSERT INTO users (full_name, email, phone, password_hash, created_at, role)
        VALUES ($name, $email, $phone, $hash, $created, $role)
        """;
    cmd.Parameters.AddWithValue("$name", req.FullName.Trim());
    cmd.Parameters.AddWithValue("$email", req.Email.Trim());
    cmd.Parameters.AddWithValue("$phone", string.IsNullOrWhiteSpace(req.Phone) ? DBNull.Value : req.Phone.Trim());
    cmd.Parameters.AddWithValue("$hash", PasswordHasher.Hash(req.Password));
    cmd.Parameters.AddWithValue("$created", DateTime.UtcNow.ToString("o"));
    cmd.Parameters.AddWithValue("$role", req.Role);
    try
    {
        cmd.ExecuteNonQuery();
    }
    catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
    {
        return Results.Conflict(new { message = "כתובת הדוא״ל כבר רשומה במערכת" });
    }
    return Results.Ok(new { message = "המשתמש נוצר" });
});

admin.MapPut("/users/{id:long}", (long id, AdminUserRequest req, ClaimsPrincipal user) =>
{
    if (ValidateUser(req) is { } error)
        return Results.BadRequest(new { message = error });
    if (id == UserId(user) && req.Role != "admin")
        return Results.BadRequest(new { message = "אי אפשר להוריד לעצמך את הרשאות המנהל" });

    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "UPDATE users SET full_name = $name, email = $email, phone = $phone, role = $role WHERE id = $id";
    cmd.Parameters.AddWithValue("$name", req.FullName.Trim());
    cmd.Parameters.AddWithValue("$email", req.Email.Trim());
    cmd.Parameters.AddWithValue("$phone", string.IsNullOrWhiteSpace(req.Phone) ? DBNull.Value : req.Phone.Trim());
    cmd.Parameters.AddWithValue("$role", req.Role);
    cmd.Parameters.AddWithValue("$id", id);
    try
    {
        return cmd.ExecuteNonQuery() == 0 ? Results.NotFound() : Results.Ok(new { message = "הפרטים עודכנו" });
    }
    catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
    {
        return Results.Conflict(new { message = "כתובת הדוא״ל כבר שייכת למשתמש אחר" });
    }
});

admin.MapPost("/users/{id:long}/password", (long id, PasswordRequest req) =>
{
    if (req.Password is null || req.Password.Length < 6)
        return Results.BadRequest(new { message = "סיסמה חייבת להכיל לפחות 6 תווים" });

    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "UPDATE users SET password_hash = $hash WHERE id = $id";
    cmd.Parameters.AddWithValue("$hash", PasswordHasher.Hash(req.Password));
    cmd.Parameters.AddWithValue("$id", id);
    return cmd.ExecuteNonQuery() == 0 ? Results.NotFound() : Results.Ok(new { message = "הסיסמה אופסה" });
});

admin.MapPost("/users/{id:long}/role", (long id, RoleRequest req, ClaimsPrincipal user) =>
{
    if (req.Role is not ("admin" or "user"))
        return Results.BadRequest(new { message = "תפקיד לא תקין" });
    if (id == UserId(user) && req.Role != "admin")
        return Results.BadRequest(new { message = "אי אפשר להוריד לעצמך את הרשאות המנהל" });

    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "UPDATE users SET role = $role WHERE id = $id";
    cmd.Parameters.AddWithValue("$role", req.Role);
    cmd.Parameters.AddWithValue("$id", id);
    return cmd.ExecuteNonQuery() == 0 ? Results.NotFound() : Results.Ok();
});

// Approve a user to capture, or take the approval back. It is given ONCE and stays saved in the database,
// so the user does not need a new approval for every capture.
admin.MapPost("/users/{id:long}/capture", (long id, CapturePermissionRequest req, CaptureService capture) =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "UPDATE users SET can_capture = $allowed WHERE id = $id RETURNING role";
    cmd.Parameters.AddWithValue("$allowed", req.Allowed ? 1 : 0);
    cmd.Parameters.AddWithValue("$id", id);
    if (cmd.ExecuteScalar() is not string role)
        return Results.NotFound();

    if (req.Allowed)
        return Results.Ok(new { message = "המשתמש אושר ללכידה" });

    // Taking the approval back also stops a capture that user is running right now (an admin may still capture)
    var status = capture.Status;
    if (role != "admin" && status.Running && status.OwnerId == id)
    {
        capture.Stop();
        return Results.Ok(new { message = "ההרשאה בוטלה, והלכידה שהמשתמש הריץ נעצרה" });
    }
    return Results.Ok(new { message = "ההרשאה ללכוד בוטלה" });
});

admin.MapDelete("/users/{id:long}", (long id, ClaimsPrincipal user, CaptureService capture) =>
{
    if (id == UserId(user))
        return Results.BadRequest(new { message = "אי אפשר למחוק את המשתמש שלך" });

    if (capture.Status.Running && capture.Status.OwnerId == id)
        capture.Stop();

    using var conn = DatabaseManager.Open();
    DatabaseManager.DeleteSessions(conn, "user_id = $id", c => c.Parameters.AddWithValue("$id", id));

    var cmd = conn.CreateCommand();
    cmd.CommandText = "DELETE FROM users WHERE id = $id";
    cmd.Parameters.AddWithValue("$id", id);
    return cmd.ExecuteNonQuery() == 0 ? Results.NotFound() : Results.Ok();
});

admin.MapGet("/sessions", (CaptureService capture) =>
{
    var status = capture.Status;
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT s.id, u.full_name, u.email, s.device, s.filter, s.started_at, s.stopped_at, s.packet_count, s.note
        FROM capture_sessions s
        LEFT JOIN users u ON u.id = s.user_id
        ORDER BY s.id DESC
        """;
    var sessions = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        var id = r.GetInt64(0);
        var running = status.Running && status.SessionId == id;
        sessions.Add(new
        {
            id,
            userName = r.IsDBNull(1) ? "(נמחק)" : r.GetString(1),
            email = r.IsDBNull(2) ? null : r.GetString(2),
            device = r.GetString(3),
            filter = r.IsDBNull(4) ? null : r.GetString(4),
            startedAt = r.GetString(5),
            stoppedAt = r.IsDBNull(6) ? null : r.GetString(6),
            packets = running ? status.Captured : r.GetInt64(7),
            note = r.IsDBNull(8) ? null : r.GetString(8),
            running,
        });
    }
    return Results.Ok(sessions);
});

admin.MapPut("/sessions/{id:long}", (long id, SessionNoteRequest req) =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "UPDATE capture_sessions SET note = $note WHERE id = $id";
    cmd.Parameters.AddWithValue("$note", string.IsNullOrWhiteSpace(req.Note) ? DBNull.Value : req.Note.Trim());
    cmd.Parameters.AddWithValue("$id", id);
    return cmd.ExecuteNonQuery() == 0 ? Results.NotFound() : Results.Ok(new { message = "ההערה נשמרה" });
});

// Search packets across all sessions (admin only). beforeId pages back through older results.
admin.MapGet("/packets", (long? sessionId, string? protocol, string? ip, long? beforeId, int? limit) =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        SELECT p.id, p.session_id, p.captured_at, p.src_ip, p.dst_ip, p.src_port, p.dst_port,
               p.protocol, p.length, p.info, u.full_name
        FROM packets p
        LEFT JOIN capture_sessions s ON s.id = p.session_id
        LEFT JOIN users u ON u.id = s.user_id
        WHERE ($s IS NULL OR p.session_id = $s)
          AND ($proto = '' OR p.protocol = $proto)
          AND ($ip = '' OR p.src_ip = $ip OR p.dst_ip = $ip)
          AND ($before IS NULL OR p.id < $before)
        ORDER BY p.id DESC
        LIMIT $limit
        """;
    cmd.Parameters.AddWithValue("$s", (object?)sessionId ?? DBNull.Value);
    cmd.Parameters.AddWithValue("$proto", protocol?.Trim() ?? "");
    cmd.Parameters.AddWithValue("$ip", ip?.Trim() ?? "");
    cmd.Parameters.AddWithValue("$before", (object?)beforeId ?? DBNull.Value);
    cmd.Parameters.AddWithValue("$limit", Math.Clamp(limit ?? 100, 1, 500));

    var packets = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        packets.Add(new
        {
            id = r.GetInt64(0),
            sessionId = r.IsDBNull(1) ? (long?)null : r.GetInt64(1),
            time = r.GetString(2),
            srcIp = r.IsDBNull(3) ? null : r.GetString(3),
            dstIp = r.IsDBNull(4) ? null : r.GetString(4),
            srcPort = r.IsDBNull(5) ? (int?)null : r.GetInt32(5),
            dstPort = r.IsDBNull(6) ? (int?)null : r.GetInt32(6),
            protocol = r.IsDBNull(7) ? null : r.GetString(7),
            length = r.IsDBNull(8) ? 0 : r.GetInt32(8),
            info = r.IsDBNull(9) ? null : r.GetString(9),
            userName = r.IsDBNull(10) ? null : r.GetString(10),
        });
    }
    return Results.Ok(packets);
});

admin.MapGet("/protocols", () =>
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT DISTINCT protocol FROM packets WHERE protocol IS NOT NULL ORDER BY protocol";
    var list = new List<string>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
        list.Add(r.GetString(0));
    return Results.Ok(list);
});

admin.MapDelete("/packets/{id:long}", (long id) =>
{
    using var conn = DatabaseManager.Open();
    using var tx = conn.BeginTransaction();
    var cmd = conn.CreateCommand();
    cmd.CommandText = """
        UPDATE capture_sessions SET packet_count = MAX(packet_count - 1, 0)
        WHERE id = (SELECT session_id FROM packets WHERE id = $id) AND stopped_at IS NOT NULL;
        DELETE FROM packets WHERE id = $id;
        """;
    cmd.Parameters.AddWithValue("$id", id);
    var deleted = cmd.ExecuteNonQuery();
    tx.Commit();
    return deleted == 0 ? Results.NotFound() : Results.Ok();
});

admin.MapDelete("/sessions/{id:long}", (long id, CaptureService capture) =>
{
    if (capture.Status.Running && capture.Status.SessionId == id)
        return Results.BadRequest(new { message = "אי אפשר למחוק סשן שעדיין לוכד. עצור אותו קודם." });

    using var conn = DatabaseManager.Open();
    DatabaseManager.DeleteSessions(conn, "id = $id", c => c.Parameters.AddWithValue("$id", id));
    return Results.Ok();
});

Console.WriteLine($"Database: {DatabaseManager.DbPath}");
app.Run();

// ==================== Helpers ====================

static long UserId(ClaimsPrincipal user) => long.Parse(user.FindFirstValue(ClaimTypes.NameIdentifier)!);

// 429 Too Many Requests = the standard HTTP answer for "you tried too many times, wait"
static IResult LockedResult(TimeSpan left) => Results.Json(new
{
    message = $"יותר מדי ניסיונות התחברות שגויים. נסה שוב בעוד {Math.Ceiling(left.TotalMinutes)} דקות",
}, statusCode: StatusCodes.Status429TooManyRequests);

static UserRecord? LoadUser(long id)
{
    using var conn = DatabaseManager.Open();
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT id, full_name, email, role FROM users WHERE id = $id";
    cmd.Parameters.AddWithValue("$id", id);
    using var r = cmd.ExecuteReader();
    return r.Read() ? new UserRecord(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3)) : null;
}

static ClaimsPrincipal CreatePrincipal(UserRecord user) =>
    new(new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
        new Claim(ClaimTypes.Name, user.FullName),
        new Claim(ClaimTypes.Email, user.Email),
        new Claim(ClaimTypes.Role, user.Role),
    }, CookieAuthenticationDefaults.AuthenticationScheme));

static long? LatestSessionId(SqliteConnection conn, long userId)
{
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT MAX(id) FROM capture_sessions WHERE user_id = $u";
    cmd.Parameters.AddWithValue("$u", userId);
    return cmd.ExecuteScalar() is long id ? id : null;
}

static string? ValidateUser(AdminUserRequest req)
{
    if (string.IsNullOrWhiteSpace(req.FullName))
        return "אנא הזן שם מלא";
    if (string.IsNullOrWhiteSpace(req.Email) || !System.Text.RegularExpressions.Regex.IsMatch(req.Email.Trim(), @"^[^\s@]+@[^\s@]+\.[^\s@]+$"))
        return "כתובת דוא״ל לא תקינה";
    if (req.Role is not ("admin" or "user"))
        return "תפקיד לא תקין";
    return null;
}

static bool CanAccessSession(SqliteConnection conn, long sessionId, ClaimsPrincipal user)
{
    if (user.IsInRole("admin"))
        return true;
    var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT user_id FROM capture_sessions WHERE id = $s";
    cmd.Parameters.AddWithValue("$s", sessionId);
    return cmd.ExecuteScalar() is long owner && owner == UserId(user);
}

record RegisterRequest(string FullName, string Email, string Password, string? Phone);
record LoginRequest(string Email, string Password, bool RememberMe);
record StartCaptureRequest(string Device, string? Filter);
record RoleRequest(string Role);
record AdminUserRequest(string FullName, string Email, string? Phone, string Role, string? Password);
record PasswordRequest(string Password);
record SessionNoteRequest(string? Note);
record CapturePermissionRequest(bool Allowed);
record UserRecord(long Id, string FullName, string Email, string Role);
