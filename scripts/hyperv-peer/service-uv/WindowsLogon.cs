using System.Security.Principal;

// One Windows logon as read from the operating system. Holds personal data: never log it.
internal sealed class WindowsLogon
{
    private const int Active = 0, Locked = 0, Unlocked = 1;

    public readonly SecurityIdentifier Human;
    public readonly int SessionId;
    public readonly long LogonSid;          // The two subauthorities after S-1-5-5.
    public readonly long AuthenticationId;  // TOKEN_STATISTICS.
    public readonly long LogonTime;         // WTSINFOEX_LEVEL1_W, FILETIME.
    public readonly int ConnectState;       // WTS_CONNECTSTATE_CLASS.
    public readonly int SessionFlags;       // WTS_SESSIONSTATE_*.

    public WindowsLogon(SecurityIdentifier human, int sessionId, long logonSid, long authenticationId, long logonTime,
        int connectState, int sessionFlags)
    {
        Human = human;
        SessionId = sessionId;
        LogonSid = logonSid;
        AuthenticationId = authenticationId;
        LogonTime = logonTime;
        ConnectState = connectState;
        SessionFlags = sessionFlags;
    }

    public bool IsUnlocked { get { return SessionFlags == Unlocked; } }

    // Every value is present, and the session is an active interactive one.
    public bool IsKnown
    {
        get
        {
            return Human != null && SessionId > 0 && LogonSid != 0 && AuthenticationId != 0 && LogonTime > 0
                && ConnectState == Active && (SessionFlags == Locked || SessionFlags == Unlocked);
        }
    }

    // No single value is documented here as unique across logons, so all of them must be equal.
    // The lock state is deliberately not compared.
    public bool IsSameLogon(WindowsLogon other)
    {
        return Human.Equals(other.Human) && SessionId == other.SessionId && LogonSid == other.LogonSid
            && AuthenticationId == other.AuthenticationId && LogonTime == other.LogonTime;
    }
}
