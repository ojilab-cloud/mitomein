using System;
using System.Security.Principal;

// One reading of the registered host, the signed-in person and their Windows logon.
// Values stay raw: SessionUserVerification alone decides which of them are acceptable.
internal sealed class LogonObservation
{
    public readonly string HostRegistrationId;
    public readonly SecurityIdentifier Human;
    public readonly int SessionId;
    public readonly long LogonSid;          // The two subauthorities after S-1-5-5.
    public readonly long AuthenticationId;  // TOKEN_STATISTICS.
    public readonly long LogonTime;         // WTSINFOEX_LEVEL1_W, FILETIME.
    public readonly int ConnectState;       // WTS_CONNECTSTATE_CLASS.
    public readonly int SessionFlags;       // WTS_SESSIONSTATE_*.

    public LogonObservation(string hostRegistrationId, SecurityIdentifier human, int sessionId, long logonSid,
        long authenticationId, long logonTime, int connectState, int sessionFlags)
    {
        HostRegistrationId = hostRegistrationId;
        Human = human;
        SessionId = sessionId;
        LogonSid = logonSid;
        AuthenticationId = authenticationId;
        LogonTime = logonTime;
        ConnectState = connectState;
        SessionFlags = sessionFlags;
    }
}

// Reads the operating system and the current registration on every call. Must not cache, and
// must not relay values reported by an interactive process or a guest. No implementation yet.
internal interface ICurrentLogon
{
    LogonObservation Read();
}

internal enum VerificationOutcome { Unknown, Verified, NotVerified }

// Asks the person in the given logon and waits for the answer. An implementation must have
// authenticated the answer itself; a result received from another process is not one.
// No implementation yet: there is no established channel from Windows Hello to the service.
internal interface IUserVerifier
{
    VerificationOutcome Verify(LogonObservation logon);
}

// LogonChanged: two readings differ. Interrupted: a session event or a newer verification came
// in between, which does not say that the person logged off.
internal enum UvRefusal { None, Closed, Busy, Logon, LogonChanged, Interrupted, NotVerified, Clock, Absent, Expired }

// Standard UV only. It names no operation, so it is neither a per-operation UV nor an approval.
internal sealed class StandardUserVerification
{
    public readonly string HostRegistrationId;
    public readonly SecurityIdentifier Human;
    public readonly long VerifiedAt; // Unix seconds, read before the person was asked.
    public readonly long ExpiresAt;  // Exclusive.

    internal StandardUserVerification(LogonObservation logon, long verifiedAt, long expiresAt)
    {
        HostRegistrationId = logon.HostRegistrationId;
        Human = logon.Human;
        VerifiedAt = verifiedAt;
        ExpiresAt = expiresAt;
    }
}

// Holds at most one verification, in memory, for one registered host and person. Ending the
// process loses it, and there is no way to export, restore or extend it.
internal sealed class SessionUserVerification
{
    private const int DefaultSeconds = 24 * 60 * 60;
    private const int Active = 0, Locked = 0, Unlocked = 1;
    private const uint SessionLock = 7, SessionUnlock = 8; // WTS_SESSION_*
    private const long MaxUnixSeconds = 9007199254740991 - DefaultSeconds;

    private sealed class Attempt
    {
        public int SessionId; // Zero until the first reading.
        public bool Ended;
    }

    private sealed class Record
    {
        public LogonObservation Logon;
        public StandardUserVerification Verification;
        public TimeSpan Started;
    }

    private readonly string host;
    private readonly SecurityIdentifier human;
    private readonly int maximumSeconds;
    private readonly ICurrentLogon logons;
    private readonly IUserVerifier verifier;
    private readonly Func<long> unixSeconds;
    private readonly Func<TimeSpan> monotonic;
    private readonly object gate = new object(); // Never held while calling the operating system.
    private Attempt attempt;
    private Record record;
    private bool closed;

    public SessionUserVerification(string hostRegistrationId, SecurityIdentifier registeredHuman, int maximumSeconds,
        ICurrentLogon logons, IUserVerifier verifier, Func<long> unixSeconds, Func<TimeSpan> monotonic)
    {
        if (string.IsNullOrEmpty(hostRegistrationId) || registeredHuman == null || logons == null || verifier == null
            || unixSeconds == null || monotonic == null) throw new ArgumentException("Incomplete configuration.");
        if (maximumSeconds <= 0 || maximumSeconds > DefaultSeconds) throw new ArgumentOutOfRangeException("maximumSeconds");
        host = hostRegistrationId;
        human = registeredHuman;
        this.maximumSeconds = maximumSeconds;
        this.logons = logons;
        this.verifier = verifier;
        this.unixSeconds = unixSeconds;
        this.monotonic = monotonic;
    }

    // Success only stores the verification; TryGetCurrent is the only way to use it.
    // A refused attempt leaves an earlier verification, and its deadline, as they were.
    public UvRefusal Confirm()
    {
        Attempt mine = new Attempt();
        lock (gate)
        {
            if (closed) return UvRefusal.Closed;
            if (attempt != null) return UvRefusal.Busy;
            attempt = mine;
        }
        try { return Confirm(mine); }
        finally { lock (gate) attempt = null; }
    }

    private UvRefusal Confirm(Attempt mine)
    {
        LogonObservation before = ReadUsable();
        // Nobody can answer on a locked desktop.
        if (before == null || before.SessionFlags != Unlocked) return UvRefusal.Logon;
        lock (gate) mine.SessionId = before.SessionId;

        long startedAt, now;
        TimeSpan started, elapsed;
        if (!ReadClocks(out startedAt, out started)) return UvRefusal.Clock;

        VerificationOutcome outcome;
        try { outcome = verifier.Verify(before); }
        catch (Exception) { outcome = VerificationOutcome.Unknown; }
        if (outcome != VerificationOutcome.Verified) return UvRefusal.NotVerified;

        LogonObservation after = ReadUsable();
        if (after == null || after.SessionFlags != Unlocked) return UvRefusal.Logon;
        if (!SameLogon(before, after)) return UvRefusal.LogonChanged;

        Record confirmed = new Record {
            Logon = before, Started = started,
            Verification = new StandardUserVerification(before, startedAt, startedAt + maximumSeconds),
        };
        if (!ReadClocks(out now, out elapsed)) return UvRefusal.Clock;
        UvRefusal age = CheckAge(confirmed, now, elapsed);
        if (age != UvRefusal.None) return age;
        lock (gate)
        {
            if (closed) return UvRefusal.Closed;
            if (mine.Ended) return UvRefusal.Interrupted;
            record = confirmed;
            return UvRefusal.None;
        }
    }

    // Reads the logon again on every call. Any refusal discards the verification, so a later
    // recovery of the reading, the logon or the clock cannot bring it back.
    public UvRefusal TryGetCurrent(out StandardUserVerification verification)
    {
        verification = null;
        Record held;
        lock (gate)
        {
            if (closed) return UvRefusal.Closed;
            held = record;
        }
        if (held == null) return UvRefusal.Absent;

        UvRefusal refusal = Check(held);
        lock (gate)
        {
            if (closed) return UvRefusal.Closed;
            // Discarded or replaced while reading: this answer is about the old one.
            if (!ReferenceEquals(record, held)) return UvRefusal.Interrupted;
            if (refusal != UvRefusal.None) record = null;
            else verification = held.Verification;
            return refusal;
        }
    }

    // SERVICE_CONTROL_SESSIONCHANGE. Can only take a verification away. A missing notification
    // proves nothing, which is why TryGetCurrent reads the logon itself. A disconnect is not a
    // logoff, but whether the same logon continues across it is unconfirmed, so it discards too.
    public void SessionChanged(uint eventType, int sessionId)
    {
        if (eventType == SessionLock || eventType == SessionUnlock) return;
        lock (gate)
        {
            if (attempt != null && (attempt.SessionId == 0 || attempt.SessionId == sessionId)) attempt.Ended = true;
            if (record != null && record.Logon.SessionId == sessionId) record = null;
        }
    }

    // The service is stopping. Permanent for this process.
    public void Close()
    {
        lock (gate)
        {
            closed = true;
            record = null;
        }
    }

    private UvRefusal Check(Record held)
    {
        LogonObservation current = ReadUsable();
        if (current == null) return UvRefusal.Logon;
        if (!SameLogon(held.Logon, current)) return UvRefusal.LogonChanged;
        long now;
        TimeSpan elapsed;
        return ReadClocks(out now, out elapsed) ? CheckAge(held, now, elapsed) : UvRefusal.Clock;
    }

    // Both clocks must agree that time remains: setting the wall clock back extends nothing.
    private UvRefusal CheckAge(Record held, long now, TimeSpan elapsed)
    {
        if (now < held.Verification.VerifiedAt || elapsed < held.Started) return UvRefusal.Clock;
        return now >= held.Verification.ExpiresAt || elapsed - held.Started >= TimeSpan.FromSeconds(maximumSeconds)
            ? UvRefusal.Expired : UvRefusal.None;
    }

    private bool ReadClocks(out long now, out TimeSpan elapsed)
    {
        now = -1;
        elapsed = TimeSpan.Zero;
        try
        {
            now = unixSeconds();
            elapsed = monotonic();
        }
        catch (Exception) { return false; }
        return now >= 0 && now <= MaxUnixSeconds && elapsed >= TimeSpan.Zero;
    }

    // Null unless every value is known and belongs to the registered host and person.
    private LogonObservation ReadUsable()
    {
        LogonObservation logon;
        try { logon = logons.Read(); }
        catch (Exception) { return null; }
        return logon != null && string.Equals(logon.HostRegistrationId, host, StringComparison.Ordinal)
            && human.Equals(logon.Human) && logon.SessionId > 0 && logon.LogonSid != 0 && logon.AuthenticationId != 0
            && logon.LogonTime > 0 && logon.ConnectState == Active
            && (logon.SessionFlags == Locked || logon.SessionFlags == Unlocked) ? logon : null;
    }

    // Host and person were already matched. No single value is documented here as unique across
    // logons, so all of them must be equal. The lock state is deliberately not compared.
    private static bool SameLogon(LogonObservation a, LogonObservation b)
    {
        return a.SessionId == b.SessionId && a.LogonSid == b.LogonSid && a.AuthenticationId == b.AuthenticationId
            && a.LogonTime == b.LogonTime;
    }
}
