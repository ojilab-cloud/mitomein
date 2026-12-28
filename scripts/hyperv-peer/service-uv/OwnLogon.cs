using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal enum LogonRefusal { None, Unavailable, Token, Elevated, Session, Subject, State, Changed }

// TOKEN_INFORMATION_CLASS values of the only items that are read.
internal enum TokenItem { User = 1, Statistics = 10, Session = 12, Elevation = 20, LogonSid = 28 }

// Where reading one item stopped. Names a check, never a value that was read.
internal enum TokenFault
{
    None, Unexpected, Open,
    SizeQuery, SizeRange,                               // Asking for the length.
    ReadBadLength, ReadTooSmall, ReadDenied, ReadOther, // GetTokenInformation failed.
    Written,                                            // Length of the answer.
    Count, Attributes, PointerLow, PointerHigh, SidLength, SidForm,
}

// Reads the logon of the calling process only: there is no way to name a process, session or
// person. The result is what this process sees about itself. It is not evidence for another
// process, so it must not become an ICurrentLogon of the service.
internal static class OwnLogon
{
    private const int TokenQuery = 8;
    private const int CurrentSession = -1, SessionInfoEx = 25, SidTypeUser = 1;
    private const uint LogonIdGroup = 0xc0000000;
    private const int Oversized = 1024, MaximumSize = 65536;
    private const int AccessDenied = 5, BadLength = 24, InsufficientBuffer = 122;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out SafeTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetTokenInformation(SafeTokenHandle token, TokenItem item, IntPtr buffer, int capacity, out int written);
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
        public readonly TokenFault Fault;
        public Refused(LogonRefusal refusal) { Refusal = refusal; }
        public Refused(TokenFault fault) { Refusal = LogonRefusal.Token; Fault = fault; }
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

    // Trial only: reads one item of this process as TryRead does, without the session or account
    // queries. oversized repeats the first version, which passed 1024 bytes for every item.
    public static TokenFault CheckToken(TokenItem item, bool oversized)
    {
        if (IntPtr.Size != 8) return TokenFault.Unexpected;
        try
        {
            using (SafeTokenHandle token = Open())
            {
                if (item == TokenItem.User) Read(token, item, oversized, ParseUser);
                else if (item == TokenItem.LogonSid) Read(token, item, oversized, ParseLogonSid);
                else Read(token, item, oversized, ParseNothing);
            }
            return TokenFault.None;
        }
        catch (Refused refused) { return refused.Fault; }
        catch (Exception) { return TokenFault.Unexpected; }
    }

    private static WindowsLogon ReadOnce()
    {
        SecurityIdentifier human;
        int session;
        long logonSid, authenticationId;
        using (SafeTokenHandle token = Open())
        {
            // An elevated token may belong to a linked logon with another AuthenticationId.
            Require(Read(token, TokenItem.Elevation, false, ParseInt32) == 0, LogonRefusal.Elevated);
            session = Read(token, TokenItem.Session, false, ParseInt32);
            Require(session > 0, LogonRefusal.Session);
            human = Read(token, TokenItem.User, false, ParseUser);
            authenticationId = Read(token, TokenItem.Statistics, false, ParseAuthenticationId);
            logonSid = Read(token, TokenItem.LogonSid, false, ParseLogonSid);
        }
        return ReadSession(human, session, logonSid, authenticationId);
    }

    private static SafeTokenHandle Open()
    {
        SafeTokenHandle token;
        Require(OpenProcessToken(GetCurrentProcess(), TokenQuery, out token), TokenFault.Open);
        return token;
    }

    // The exact size of a fixed structure, or zero for one that ends with a SID.
    private static int FixedSize(TokenItem item)
    {
        if (item == TokenItem.Elevation || item == TokenItem.Session) return 4;
        return item == TokenItem.Statistics ? 56 : 0;
    }

    private static T Read<T>(SafeTokenHandle token, TokenItem item, bool oversized, Func<IntPtr, int, T> parse)
    {
        int exact = FixedSize(item), written;
        int size = oversized ? Oversized : exact != 0 ? exact : QuerySize(token, item);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(token, item, buffer, size, out written)) throw new Refused(ReadFault());
            Require(exact != 0 ? written == exact : written >= Minimum(item) && written <= size, TokenFault.Written);
            return parse(buffer, written);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static int QuerySize(SafeTokenHandle token, TokenItem item)
    {
        int size;
        Require(!GetTokenInformation(token, item, IntPtr.Zero, 0, out size)
            && Marshal.GetLastWin32Error() == InsufficientBuffer, TokenFault.SizeQuery);
        Require(size >= Minimum(item) && size <= MaximumSize, TokenFault.SizeRange);
        return size;
    }

    // The part before the SID: TOKEN_USER, or TOKEN_GROUPS with one entry.
    private static int Minimum(TokenItem item) { return item == TokenItem.User ? 16 : 24; }

    private static TokenFault ReadFault()
    {
        switch (Marshal.GetLastWin32Error())
        {
            case AccessDenied: return TokenFault.ReadDenied;
            case BadLength: return TokenFault.ReadBadLength;
            case InsufficientBuffer: return TokenFault.ReadTooSmall;
            default: return TokenFault.ReadOther;
        }
    }

    private static bool ParseNothing(IntPtr buffer, int length) { return true; }
    private static int ParseInt32(IntPtr buffer, int length) { return Marshal.ReadInt32(buffer); }
    // TOKEN_STATISTICS: TokenId, then AuthenticationId.
    private static long ParseAuthenticationId(IntPtr buffer, int length) { return Marshal.ReadInt64(buffer, 8); }
    private static SecurityIdentifier ParseUser(IntPtr buffer, int length) { return ReadSid(buffer, length, 0); }

    // TOKEN_GROUPS with exactly one entry: count, padding, SID pointer, attributes.
    private static long ParseLogonSid(IntPtr buffer, int length)
    {
        Require(Marshal.ReadInt32(buffer) == 1, TokenFault.Count);
        Require((unchecked((uint)Marshal.ReadInt32(buffer, 16)) & LogonIdGroup) == LogonIdGroup, TokenFault.Attributes);
        SecurityIdentifier sid = ReadSid(buffer, length, 8);
        Require(sid.BinaryLength == 20 && sid.Value.StartsWith("S-1-5-5-", StringComparison.Ordinal), TokenFault.SidForm);
        byte[] bytes = new byte[20];
        sid.GetBinaryForm(bytes, 0);
        return BitConverter.ToInt64(bytes, 12);
    }

    // The structures hold absolute pointers back into the same buffer.
    private static SecurityIdentifier ReadSid(IntPtr buffer, int length, int pointerOffset)
    {
        long offset = Marshal.ReadIntPtr(buffer, pointerOffset).ToInt64() - buffer.ToInt64();
        Require(offset >= pointerOffset + 16, TokenFault.PointerLow);
        Require(offset <= length - 8, TokenFault.PointerHigh);
        int parts = Marshal.ReadByte(buffer, (int)offset + 1), size = 8 + 4 * parts;
        Require(Marshal.ReadByte(buffer, (int)offset) == 1 && parts <= 15, TokenFault.SidForm);
        Require(size <= length - offset, TokenFault.SidLength);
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

    private static void Require(bool condition, TokenFault fault)
    {
        if (!condition) throw new Refused(fault);
    }
}
