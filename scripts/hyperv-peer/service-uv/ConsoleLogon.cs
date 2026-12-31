using System;
using System.Runtime.InteropServices;

// Reads who is signed in at the physical console, as Windows reports it to LocalSystem. There
// is no parameter: a guest or another process cannot choose the session that is read. It shows
// a logon, not that the person is present or was verified.
internal static class ConsoleLogon
{
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    internal static extern bool WTSQueryUserToken(int session, out LogonToken token);

    // One reading. The token and the session are separate sources, so a single reading may mix
    // two logons. The caller must read again later and require IsSameLogon.
    public static LogonRefusal TryRead(out WindowsLogon logon)
    {
        logon = null;
        if (IntPtr.Size != 8) return LogonRefusal.Unavailable; // LogonToken assumes x64 structures.
        try
        {
            int session = WTSGetActiveConsoleSessionId();
            LogonRefusedException.Require(session > 0, LogonRefusal.Session); // -1: none is attached.
            LogonToken token;
            LogonRefusedException.Require(WTSQueryUserToken(session, out token), LogonRefusal.Token);
            // Windows picked the token by session, so the names in the session add nothing.
            using (token) logon = token.ReadLogon(session, (human, user, domain) => true);
            return LogonRefusal.None;
        }
        catch (LogonRefusedException refused) { return refused.Refusal; }
        catch (Exception) { return LogonRefusal.Unavailable; }
    }
}
