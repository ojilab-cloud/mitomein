using System;
using System.Security.Cryptography;
using System.Security.Principal;

/// <summary>Names one Windows logon of the registered person with a random value, G. Broker ties a
/// user verification to it. It is not a secret and proves nobody's presence. It exists only in this
/// object: there is no way to store, export or restore it, and a discarded value never returns.</summary>
internal sealed class LogonGeneration
{
    private const uint SessionLock = 7, SessionUnlock = 8; // WTS_SESSION_*

    private readonly Func<WindowsLogon> readLogon;
    private readonly object gate = new object(); // Never held while calling the operating system.
    private WindowsLogon logon;
    private string value;
    private long changes; // Counts everything that makes a reading in progress unusable.
    private bool closed;

    /// <param name="readLogon">Reads Windows on every call. Returns null or throws unless the
    /// registered person is signed in and active at the console.</param>
    public LogonGeneration(Func<WindowsLogon> readLogon)
    {
        if (readLogon == null) throw new ArgumentNullException("readLogon");
        this.readLogon = readLogon;
    }

    /// <summary>The console logon of the registered person, or null.</summary>
    public static WindowsLogon ReadConsole(SecurityIdentifier human)
    {
        WindowsLogon logon;
        return ConsoleLogon.TryRead(out logon) == LogonRefusal.None && human.Equals(logon.Human) ? logon : null;
    }

    /// <summary>Reads the logon again and returns its G, or null if that is not certain. A logon
    /// that is unknown or differs discards G for good; a later call may name a logon anew.</summary>
    public string Read()
    {
        WindowsLogon held;
        long started;
        lock (gate)
        {
            if (closed) return null;
            held = logon;
            started = changes;
        }
        WindowsLogon current = ReadUsable();
        // One reading may mix two logons, so a new one is named only after two equal readings.
        WindowsLogon expected = held ?? ReadUsable();
        bool same = current != null && expected != null && expected.IsSameLogon(current);
        lock (gate)
        {
            if (closed || changes != started) return null;
            if (!same)
            {
                Discard();
                return null;
            }
            if (value == null)
            {
                byte[] random = new byte[32];
                using (RandomNumberGenerator source = RandomNumberGenerator.Create()) source.GetBytes(random);
                value = Convert.ToBase64String(random).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                logon = current;
                changes++; // Another first reading must not replace it.
            }
            return value;
        }
    }

    /// <summary>SERVICE_CONTROL_SESSIONCHANGE. Can only discard. A missing notification proves
    /// nothing, which is why <see cref="Read"/> reads the logon itself.</summary>
    public void SessionChanged(uint eventType, int sessionId)
    {
        if (eventType == SessionLock || eventType == SessionUnlock) return;
        // Without a named logon, a reading in progress may be about any session.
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
        value = null;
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
