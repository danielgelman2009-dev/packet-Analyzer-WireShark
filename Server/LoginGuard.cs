using System.Collections.Concurrent;

namespace packet_Analyzer_WireShark_;

// Protects logging in from password guessing (brute force).
//
// It counts wrong passwords per email address. ONE LoginGuard object is shared by the website
// (/api/login) and the socket server (LOGIN), so both count together.
//
//   - 5 wrong passwords within 5 minutes  ->  that email is locked for 5 minutes
//   - while it is locked even the RIGHT password is refused (otherwise guessing would still work)
//   - a successful login resets the count
//
// The lock is per email and not per user, so an email that is not registered gets locked exactly the
// same way - the answer never tells an attacker whether an email exists in the system.
public sealed class LoginGuard
{
    public const int MaxFailures = 5;
    public static readonly TimeSpan LockDuration = TimeSpan.FromMinutes(5);

    // If someone sends failed logins for a huge number of different emails, the dictionary is cleaned
    // of entries that no longer matter (see IsOver), so it can't grow without limit.
    // The cleaning goes over every entry, so it runs at most once a minute - not on every failed login.
    private const int CleanupAbove = 10_000;
    private static readonly TimeSpan CleanupEvery = TimeSpan.FromMinutes(1);
    private long _nextCleanupTicks; // read and written with Interlocked, because many threads use it

    // Failures = wrong passwords in a row, LastFailure = when the last one happened,
    // LockedUntil = null when the email is not locked
    private readonly record struct Attempts(int Failures, DateTimeOffset LastFailure, DateTimeOffset? LockedUntil);

    // ConcurrentDictionary because many threads use it at the same time:
    // web requests and every TCP client has its own thread
    private readonly ConcurrentDictionary<string, Attempts> _attempts = new();
    private readonly ILogger<LoginGuard>? _logger;
    private readonly TimeProvider _time; // the clock - a test can pass a fake clock instead of waiting 5 minutes

    public LoginGuard(ILogger<LoginGuard>? logger = null, TimeProvider? time = null)
    {
        _logger = logger;
        _time = time ?? TimeProvider.System;
    }

    // Call BEFORE checking the password.
    // Returns how much time is left if the email is locked, or null if it may try to log in.
    public TimeSpan? LockedFor(string email)
    {
        if (!_attempts.TryGetValue(Key(email), out var a) || a.LockedUntil == null)
            return null;
        var left = a.LockedUntil.Value - _time.GetUtcNow();
        return left > TimeSpan.Zero ? left : null;
    }

    // Call after a wrong password. Returns true if this failure locked the email.
    public bool RecordFailure(string email)
    {
        var key = Key(email);
        var now = _time.GetUtcNow();

        var result = _attempts.AddOrUpdate(key,
            _ => Fail(0),
            (_, a) =>
            {
                if (a.LockedUntil > now)
                    return a;                          // already locked - the lock is not extended
                return IsOver(a, now) ? Fail(0) : Fail(a.Failures);
            });

        if (_attempts.Count > CleanupAbove && now.UtcTicks >= Interlocked.Read(ref _nextCleanupTicks))
        {
            Interlocked.Exchange(ref _nextCleanupTicks, (now + CleanupEvery).UtcTicks);
            RemoveFinished(now);
        }

        var lockedNow = result.LockedUntil != null && result.LastFailure == now;
        if (lockedNow)
            _logger?.LogWarning("Login for {Email} locked for {Minutes} minutes after {Count} wrong passwords",
                key, LockDuration.TotalMinutes, MaxFailures);
        return lockedNow;

        // One more failure; the last allowed one starts the lock
        Attempts Fail(int before)
        {
            var failures = before + 1;
            return new Attempts(failures, now, failures >= MaxFailures ? now + LockDuration : null);
        }
    }

    // Call after a successful login
    public void RecordSuccess(string email) => _attempts.TryRemove(Key(email), out _);

    // An entry is over when its lock has ended, or (without a lock) when the last failure is older
    // than LockDuration - the count then starts again from zero, so the entry can be thrown away.
    private static bool IsOver(Attempts a, DateTimeOffset now) =>
        (a.LockedUntil ?? a.LastFailure + LockDuration) <= now;

    private void RemoveFinished(DateTimeOffset now)
    {
        foreach (var (key, a) in _attempts)
            if (IsOver(a, now))
                _attempts.TryRemove(key, out _);
    }

    // "Dan@Mail.com " and "dan@mail.com" are the same email (the database compares emails without case too)
    private static string Key(string email) => email.Trim().ToLowerInvariant();
}
