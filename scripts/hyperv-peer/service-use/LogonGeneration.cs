using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;

/// <summary>Holds the one Windows logon in which the registered person was verified, and names it with
/// a random value, G. G is not a secret. It exists only in this object: there is no way to store,
/// export or restore it, and a discarded one never returns. Only another verification makes a new one.</summary>
internal sealed class LogonGeneration
{
    private const uint SessionLock = 7, SessionUnlock = 8; // WTS_SESSION_*

    private readonly Func<WindowsLogon> readLogon;
    private readonly Func<long> unixSeconds;
    private readonly Func<TimeSpan> monotonic;
    private readonly object gate = new object(); // Never held while calling the operating system.
    private WindowsLogon logon;
    private VerifiedLogin login;
    private TimeSpan asked;
    private long changes; // Counts everything that makes a reading or a question in progress unusable.
    private bool closed;

    /// <param name="readLogon">Reads Windows on every call. Returns null or throws unless the
    /// registered person is signed in and active at the console.</param>
    /// <param name="monotonic">Omitted: a stopwatch. Setting the host clock back must not extend a verification.</param>
    public LogonGeneration(Func<WindowsLogon> readLogon, Func<long> unixSeconds, Func<TimeSpan> monotonic = null)
    {
        if (readLogon == null) throw new ArgumentNullException("readLogon");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        this.readLogon = readLogon;
        this.unixSeconds = unixSeconds;
        Stopwatch running = Stopwatch.StartNew();
        this.monotonic = monotonic ?? (() => running.Elapsed);
    }

    /// <summary>The console logon of the registered person, or null.</summary>
    public static WindowsLogon ReadConsole(SecurityIdentifier human)
    {
        WindowsLogon logon;
        return ConsoleLogon.TryRead(out logon) == LogonRefusal.None && human.Equals(logon.Human) ? logon : null;
    }

    /// <summary>Asks the person and names the logon only if it was the same, without a break, before
    /// and after a successful answer. Discards an earlier verification first.</summary>
    /// <param name="ask">Returns StopCode.None only if Windows verified the person in the given logon.</param>
    /// <returns>StopCode.None or the reason why there is no verification.</returns>
    public uint Confirm(Func<WindowsLogon, uint> ask)
    {
        if (ask == null) throw new ArgumentNullException("ask");
        long started;
        lock (gate)
        {
            Discard();
            started = changes;
        }
        // One reading may mix two logons, so a logon is accepted only after two equal readings.
        WindowsLogon first = ReadUsable(), before = ReadUsable();
        if (first == null || before == null || !first.IsSameLogon(before) || !before.IsUnlocked)
            return UseStopCode.UserLogonUnavailable;
        long verifiedAt = unixSeconds();
        TimeSpan now = monotonic();
        uint refused = ask(before);
        if (refused != StopCode.None) return refused;
        WindowsLogon after = ReadUsable();
        if (after == null || !after.IsUnlocked || !before.IsSameLogon(after)) return UseStopCode.UserLogonChanged;

        byte[] random = new byte[32];
        using (RandomNumberGenerator source = RandomNumberGenerator.Create()) source.GetBytes(random);
        string value = Convert.ToBase64String(random).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        lock (gate)
        {
            if (closed || changes != started) return UseStopCode.UserLogonChanged;
            logon = after;
            login = new VerifiedLogin(value, verifiedAt);
            asked = now;
            return StopCode.None;
        }
    }

    /// <summary>Reads the logon again and returns its verification, or null if that is not certain.
    /// A logon that is unknown or differs, or 24 hours, discards the verification for good.</summary>
    public VerifiedLogin Read()
    {
        WindowsLogon held;
        long started;
        TimeSpan since;
        lock (gate)
        {
            if (closed || login == null) return null;
            held = logon;
            since = asked;
            started = changes;
        }
        WindowsLogon current = ReadUsable();
        bool valid = current != null && held.IsSameLogon(current)
            && monotonic() - since < TimeSpan.FromSeconds(VerifiedLogin.MaximumAge);
        lock (gate)
        {
            if (closed || changes != started) return null;
            if (!valid) Discard();
            return login;
        }
    }

    /// <summary>SERVICE_CONTROL_SESSIONCHANGE. Can only discard. A missing notification proves
    /// nothing, which is why <see cref="Read"/> reads the logon itself.</summary>
    public void SessionChanged(uint eventType, int sessionId)
    {
        if (eventType == SessionLock || eventType == SessionUnlock) return;
        // Without a named logon, a question in progress may be about any session.
        lock (gate) if (logon == null || logon.SessionId == sessionId) Discard();
    }

    /// <summary>A notification that cannot be attributed to a session may be about this one.</summary>
    public void SessionUnknown() { lock (gate) Discard(); }

    /// <summary>The service is stopping. Permanent for this process.</summary>
    public void Close()
    {
        lock (gate)
        {
            closed = true;
            Discard();
        }
    }

    private void Discard()
    {
        logon = null;
        login = null;
        changes++;
    }

    private WindowsLogon ReadUsable()
    {
        try
        {
            WindowsLogon read = readLogon();
            return read != null && read.IsKnown ? read : null;
        }
        catch (Exception) { return null; }
    }
}
