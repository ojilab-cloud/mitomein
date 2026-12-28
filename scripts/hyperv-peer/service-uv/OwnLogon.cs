using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal enum LogonRefusal { None, Unavailable, Token, Elevated, Session, Subject, State, Changed }

// Reads the logon of the calling process only: there is no way to name a process, session or
// person. The result is what this process sees about itself. It is not evidence for another
// process, so it must not become an ICurrentLogon of the service.
internal static class OwnLogon
{
    private const int TokenQuery = 8;
    private const int TokenUser = 1, TokenStatistics = 10, TokenSessionId = 12, TokenElevation = 20, TokenLogonSid = 28;
    private const int CurrentSession = -1, SessionInfoEx = 25, SidTypeUser = 1;
    private const uint LogonIdGroup = 0xc0000000;
    private const int Capacity = 1024; // All five token answers are far smaller.

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out SafeTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool GetTokenInformation(SafeTokenHandle token, int kind, IntPtr buffer, int capacity, out int written);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupAccountSidW(IntPtr system, byte[] sid, [Out] char[] name, ref int nameLength,
        [Out] char[] domain, ref int domainLength, out int use);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr data, out int bytes);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern void WTSFreeMemory(IntPtr data);

    private sealed class SafeTokenHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeTokenHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    private sealed class Refused : Exception
    {
        public readonly LogonRefusal Refusal;
        public Refused(LogonRefusal refusal) { Refusal = refusal; }
    }

    // The token and the session are separate sources, so both are read twice. Anything that
    // differs, including the lock state, means the values may not belong together.
    public static LogonRefusal TryRead(out WindowsLogon logon)
    {
        logon = null;
        if (IntPtr.Size != 8) return LogonRefusal.Unavailable; // Structure offsets below are x64.
        try
        {
            WindowsLogon first = ReadOnce(), second = ReadOnce();
            if (!first.IsSameLogon(second) || first.SessionFlags != second.SessionFlags) return LogonRefusal.Changed;
            logon = second;
            return LogonRefusal.None;
        }
        catch (Refused refused) { return refused.Refusal; }
        catch (Exception) { return LogonRefusal.Unavailable; }
    }

    private static WindowsLogon ReadOnce()
    {
        SecurityIdentifier human;
        int session;
        long logonSid, authenticationId;
        IntPtr buffer = Marshal.AllocHGlobal(Capacity);
        try
        {
            SafeTokenHandle token;
            Require(OpenProcessToken(GetCurrentProcess(), TokenQuery, out token), LogonRefusal.Token);
            using (token)
            {
                // An elevated token may belong to a linked logon with another AuthenticationId.
                Query(token, TokenElevation, buffer, 4);
                Require(Marshal.ReadInt32(buffer) == 0, LogonRefusal.Elevated);
                Query(token, TokenSessionId, buffer, 4);
                session = Marshal.ReadInt32(buffer);
                Require(session > 0, LogonRefusal.Session);
                human = ReadSid(buffer, Query(token, TokenUser, buffer, 16), 0);
                // TOKEN_STATISTICS: TokenId, then AuthenticationId.
                Query(token, TokenStatistics, buffer, 16);
                authenticationId = Marshal.ReadInt64(buffer, 8);
                logonSid = ReadLogonSid(buffer, Query(token, TokenLogonSid, buffer, 24));
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        return ReadSession(human, session, logonSid, authenticationId);
    }

    private static int Query(SafeTokenHandle token, int kind, IntPtr buffer, int minimum)
    {
        int written;
        Require(GetTokenInformation(token, kind, buffer, Capacity, out written) && written >= minimum && written <= Capacity,
            LogonRefusal.Token);
        return written;
    }

    // TOKEN_GROUPS with exactly one entry: count, padding, SID pointer, attributes.
    private static long ReadLogonSid(IntPtr buffer, int length)
    {
        Require(Marshal.ReadInt32(buffer) == 1
            && (unchecked((uint)Marshal.ReadInt32(buffer, 16)) & LogonIdGroup) == LogonIdGroup, LogonRefusal.Token);
        SecurityIdentifier sid = ReadSid(buffer, length, 8);
        Require(sid.BinaryLength == 20 && sid.Value.StartsWith("S-1-5-5-", StringComparison.Ordinal), LogonRefusal.Token);
        byte[] bytes = new byte[20];
        sid.GetBinaryForm(bytes, 0);
        return BitConverter.ToInt64(bytes, 12);
    }

    // The structures hold absolute pointers back into the same buffer.
    private static SecurityIdentifier ReadSid(IntPtr buffer, int length, int pointerOffset)
    {
        long offset = Marshal.ReadIntPtr(buffer, pointerOffset).ToInt64() - buffer.ToInt64();
        Require(offset >= pointerOffset + 16 && offset <= length - 8, LogonRefusal.Token);
        int size = 8 + 4 * Marshal.ReadByte(buffer, (int)offset + 1);
        Require(size <= length - offset, LogonRefusal.Token);
        byte[] sid = new byte[size];
        Marshal.Copy(new IntPtr(buffer.ToInt64() + offset), sid, 0, size);
        return new SecurityIdentifier(sid, 0);
    }

    private static WindowsLogon ReadSession(SecurityIdentifier human, int session, long logonSid, long authenticationId)
    {
        IntPtr data;
        int bytes;
        Require(WTSQuerySessionInformationW(IntPtr.Zero, CurrentSession, SessionInfoEx, out data, out bytes)
            && data != IntPtr.Zero, LogonRefusal.Session);
        try
        {
            // WTSINFOEXW: Level and padding, then WTSINFOEX_LEVEL1_W: SessionId, SessionState,
            // SessionFlags, station[33], user[21], domain[18], padding and five FILETIMEs.
            const int start = 8, user = start + 78, domain = start + 120, logon = start + 160, now = logon + 32;
            Require(bytes >= now + 8 && Marshal.ReadInt32(data) == 1 && Marshal.ReadInt32(data, start) == session,
                LogonRefusal.Session);
            // A process started as someone else shares the session but not its person.
            Require(IsAccount(human, ReadText(data, user, 21), ReadText(data, domain, 18)), LogonRefusal.Subject);
            WindowsLogon read = new WindowsLogon(human, session, logonSid, authenticationId, Marshal.ReadInt64(data, logon),
                Marshal.ReadInt32(data, start + 4), Marshal.ReadInt32(data, start + 8));
            Require(read.IsKnown && Marshal.ReadInt64(data, now) >= read.LogonTime, LogonRefusal.State);
            return read;
        }
        finally { WTSFreeMemory(data); }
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

    // A field without a terminator may be cut off, so it matches nobody.
    private static string ReadText(IntPtr data, int offset, int capacity)
    {
        char[] text = new char[capacity];
        Marshal.Copy(new IntPtr(data.ToInt64() + offset), text, 0, capacity);
        int length = Array.IndexOf(text, '\0');
        return length < 0 ? "" : new string(text, 0, length);
    }

    private static void Require(bool condition, LogonRefusal refusal)
    {
        if (!condition) throw new Refused(refusal);
    }
}
