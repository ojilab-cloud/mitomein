using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Reads the logon of the calling process only: there is no way to name a process, session or
// person. The result is what this process sees about itself. It is not evidence for another
// process, so it must not become an ICurrentLogon of the service.
internal static class OwnLogon
{
    private const int TokenQuery = 8;
    private const int CurrentSession = -1, SidTypeUser = 1;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out LogonToken token);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupAccountSidW(IntPtr system, byte[] sid, [Out] char[] name, ref int nameLength,
        [Out] char[] domain, ref int domainLength, out int use);

    // The token and the session are separate sources, so both are read twice. Anything that
    // differs, including the lock state, means the values may not belong together.
    public static LogonRefusal TryRead(out WindowsLogon logon)
    {
        logon = null;
        if (IntPtr.Size != 8) return LogonRefusal.Unavailable; // LogonToken assumes x64 structures.
        try
        {
            WindowsLogon first = ReadOnce(), second = ReadOnce();
            if (!first.IsSameLogon(second) || first.SessionFlags != second.SessionFlags) return LogonRefusal.Changed;
            logon = second;
            return LogonRefusal.None;
        }
        catch (LogonRefusedException refused) { return refused.Refusal; }
        catch (Exception) { return LogonRefusal.Unavailable; }
    }

    private static WindowsLogon ReadOnce()
    {
        LogonToken token;
        LogonRefusedException.Require(OpenProcessToken(GetCurrentProcess(), TokenQuery, out token), LogonRefusal.Token);
        using (token)
        {
            // An elevated token may belong to a linked logon with another AuthenticationId.
            LogonRefusedException.Require(!token.IsElevated, LogonRefusal.Elevated);
            // A process started as someone else shares the session but not its person.
            return token.ReadLogon(CurrentSession, IsAccount);
        }
    }

    private static bool IsAccount(SecurityIdentifier human, string user, string domain)
    {
        byte[] sid = new byte[human.BinaryLength];
        human.GetBinaryForm(sid, 0);
        char[] name = new char[256], authority = new char[256];
        int nameLength = name.Length, authorityLength = authority.Length, use;
        return user.Length > 0 && domain.Length > 0
            && LookupAccountSidW(IntPtr.Zero, sid, name, ref nameLength, authority, ref authorityLength, out use)
            && use == SidTypeUser && nameLength > 0 && nameLength < name.Length
            && authorityLength > 0 && authorityLength < authority.Length
            && string.Equals(new string(name, 0, nameLength), user, StringComparison.OrdinalIgnoreCase)
            && string.Equals(new string(authority, 0, authorityLength), domain, StringComparison.OrdinalIgnoreCase);
    }
}
