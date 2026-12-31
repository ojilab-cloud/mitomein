using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal enum LogonRefusal { None, Unavailable, Token, Elevated, Session, Subject, State, Changed }

internal sealed class LogonRefusedException : Exception
{
    public readonly LogonRefusal Refusal;
    public LogonRefusedException(LogonRefusal refusal) : base("Logon refused: " + refusal) { Refusal = refusal; }

    internal static void Require(bool condition, LogonRefusal refusal)
    {
        if (!condition) throw new LogonRefusedException(refusal);
    }
}

// An access token that is only queried: never duplicated, impersonated or changed. Which token
// and session are read, and what the result may be used for, is decided by the caller.
// Structure offsets are x64.
internal sealed class LogonToken : SafeHandleZeroOrMinusOneIsInvalid
{
    // TOKEN_INFORMATION_CLASS values of the only items that are read.
    private enum TokenItem { User = 1, Statistics = 10, Session = 12, Elevation = 20, LogonSid = 28 }

    private const int SessionInfoEx = 25;
    private const uint LogonIdGroup = 0xc0000000;
    private const int MaximumSize = 65536, InsufficientBuffer = 122;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetTokenInformation(LogonToken token, TokenItem item, IntPtr buffer, int capacity, out int written);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info, out IntPtr data, out int bytes);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern void WTSFreeMemory(IntPtr data);

    public LogonToken() : base(true) { }
    protected override bool ReleaseHandle() { return CloseHandle(handle); }

    public bool IsElevated { get { return Read(TokenItem.Elevation, ParseInt32) != 0; } }

    /// <param name="querySession">Session passed to WTS. Its answer must name the token's session.</param>
    /// <param name="isPerson">Compares the token's user with the user and domain names of the session.</param>
    public WindowsLogon ReadLogon(int querySession, Func<SecurityIdentifier, string, string, bool> isPerson)
    {
        int session = Read(TokenItem.Session, ParseInt32);
        Require(session > 0, LogonRefusal.Session);
        SecurityIdentifier human = Read(TokenItem.User, ParseUser);
        long authenticationId = Read(TokenItem.Statistics, ParseAuthenticationId);
        long logonSid = Read(TokenItem.LogonSid, ParseLogonSid);

        IntPtr data;
        int bytes;
        Require(WTSQuerySessionInformationW(IntPtr.Zero, querySession, SessionInfoEx, out data, out bytes)
            && data != IntPtr.Zero, LogonRefusal.Session);
        try
        {
            // WTSINFOEXW: Level and padding, then WTSINFOEX_LEVEL1_W: SessionId, SessionState,
            // SessionFlags, station[33], user[21], domain[18], padding and five FILETIMEs.
            const int start = 8, user = start + 78, domain = start + 120, logon = start + 160, now = logon + 32;
            Require(bytes >= now + 8 && Marshal.ReadInt32(data) == 1 && Marshal.ReadInt32(data, start) == session,
                LogonRefusal.Session);
            Require(isPerson(human, ReadText(data, user, 21), ReadText(data, domain, 18)), LogonRefusal.Subject);
            WindowsLogon read = new WindowsLogon(human, session, logonSid, authenticationId, Marshal.ReadInt64(data, logon),
                Marshal.ReadInt32(data, start + 4), Marshal.ReadInt32(data, start + 8));
            Require(read.IsKnown && Marshal.ReadInt64(data, now) >= read.LogonTime, LogonRefusal.State);
            return read;
        }
        finally { WTSFreeMemory(data); }
    }

    // The exact size of a fixed structure, or zero for one that ends with a SID.
    private static int FixedSize(TokenItem item)
    {
        if (item == TokenItem.Elevation || item == TokenItem.Session) return 4;
        return item == TokenItem.Statistics ? 56 : 0;
    }

    // Windows refused TokenElevation with a larger buffer, so every item gets its exact length.
    private T Read<T>(TokenItem item, Func<IntPtr, int, T> parse)
    {
        int exact = FixedSize(item), written;
        int size = exact != 0 ? exact : QuerySize(item);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            Require(GetTokenInformation(this, item, buffer, size, out written), LogonRefusal.Token);
            Require(exact != 0 ? written == exact : written >= Minimum(item) && written <= size, LogonRefusal.Token);
            return parse(buffer, written);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private int QuerySize(TokenItem item)
    {
        int size;
        Require(!GetTokenInformation(this, item, IntPtr.Zero, 0, out size)
            && Marshal.GetLastWin32Error() == InsufficientBuffer, LogonRefusal.Token);
        Require(size >= Minimum(item) && size <= MaximumSize, LogonRefusal.Token);
        return size;
    }

    // The part before the SID: TOKEN_USER, or TOKEN_GROUPS with one entry.
    private static int Minimum(TokenItem item) { return item == TokenItem.User ? 16 : 24; }

    private static int ParseInt32(IntPtr buffer, int length) { return Marshal.ReadInt32(buffer); }
    // TOKEN_STATISTICS: TokenId, then AuthenticationId.
    private static long ParseAuthenticationId(IntPtr buffer, int length) { return Marshal.ReadInt64(buffer, 8); }
    private static SecurityIdentifier ParseUser(IntPtr buffer, int length) { return ReadSid(buffer, length, 0); }

    // TOKEN_GROUPS with exactly one entry: count, padding, SID pointer, attributes.
    private static long ParseLogonSid(IntPtr buffer, int length)
    {
        Require(Marshal.ReadInt32(buffer) == 1, LogonRefusal.Token);
        Require((unchecked((uint)Marshal.ReadInt32(buffer, 16)) & LogonIdGroup) == LogonIdGroup, LogonRefusal.Token);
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
        Require(offset >= pointerOffset + 16, LogonRefusal.Token);
        Require(offset <= length - 8, LogonRefusal.Token);
        int parts = Marshal.ReadByte(buffer, (int)offset + 1), size = 8 + 4 * parts;
        Require(Marshal.ReadByte(buffer, (int)offset) == 1 && parts <= 15, LogonRefusal.Token);
        Require(size <= length - offset, LogonRefusal.Token);
        byte[] sid = new byte[size];
        Marshal.Copy(new IntPtr(buffer.ToInt64() + offset), sid, 0, size);
        return new SecurityIdentifier(sid, 0);
    }

    // A field without a terminator may be cut off, so it matches nobody.
    private static string ReadText(IntPtr data, int offset, int capacity)
    {
        char[] text = new char[capacity];
        Marshal.Copy(new IntPtr(data.ToInt64() + offset), text, 0, capacity);
        int length = Array.IndexOf(text, '\0');
        return length < 0 ? "" : new string(text, 0, length);
    }

    private static void Require(bool condition, LogonRefusal refusal) { LogonRefusedException.Require(condition, refusal); }
}
