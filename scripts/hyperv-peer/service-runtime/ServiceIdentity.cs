using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

internal sealed class TokenFacts
{
    public readonly SecurityIdentifier User;
    public readonly ReadOnlyCollection<SecurityIdentifier> Groups;
    public readonly ReadOnlyCollection<long> Privileges;

    public TokenFacts(SecurityIdentifier user, IList<SecurityIdentifier> groups, IList<long> privileges)
    {
        User = user;
        Groups = new List<SecurityIdentifier>(groups).AsReadOnly();
        Privileges = new List<long>(privileges).AsReadOnly();
    }
}

// Checks the actual process token. It neither changes the token nor proves the SCM
// configuration, binary provenance or the rights granted by object ACLs.
internal static class ServiceIdentity
{
    private const int TokenQuery = 8, TokenUser = 1, TokenGroups = 2, TokenPrivileges = 3;
    private const string BuiltinUsers = "S-1-5-32-545";

    // LUIDs from the SE_*_PRIVILEGE constants in wdm.h. This is the documented NetworkService
    // set plus the usual user rights; the set of a real virtual account is not yet measured.
    // SeAssignPrimaryToken (3) and SeImpersonate (29) are left out although that set has them:
    // a process that parses guest input could use them to run as another account.
    // A disabled privilege is still checked because its holder can enable it.
    private static readonly ReadOnlyCollection<long> AllowedPrivileges = Array.AsReadOnly(new long[] {
        5,  // SeIncreaseQuota
        19, // SeShutdown
        21, // SeAudit
        23, // SeChangeNotify
        25, // SeUndock
        30, // SeCreateGlobal
        33, // SeIncreaseWorkingSet
        34, // SeTimeZone
    });

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out SafeTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetTokenInformation(SafeTokenHandle token, int kind, IntPtr buffer, int capacity, out int written);

    private sealed class SafeTokenHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeTokenHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    public static uint Check()
    {
        SecurityIdentifier account;
        return Check(out account);
    }

    // account is the SID Windows resolved for the service, and is set only on success.
    public static uint Check(out SecurityIdentifier account)
    {
        account = null;
        try
        {
            SecurityIdentifier expected = (SecurityIdentifier)new NTAccount(HyperVHostSetupPolicy.ServiceAccount)
                .Translate(typeof(SecurityIdentifier));
            uint result = Evaluate(expected, ReadProcessToken());
            if (result == StopCode.None) account = expected;
            return result;
        }
        catch (Exception) { return StopCode.IdentityUnavailable; }
    }

    public static uint Evaluate(SecurityIdentifier expected, TokenFacts token)
    {
        if (!expected.Equals(token.User)) return StopCode.NotDedicatedAccount;
        foreach (SecurityIdentifier group in token.Groups)
            if (IsForbidden(group)) return StopCode.ForbiddenGroup;
        foreach (long privilege in token.Privileges)
            if (!AllowedPrivileges.Contains(privilege)) return StopCode.ForbiddenPrivilege;
        return StopCode.None;
    }

    // Attributes are ignored on purpose: even a deny-only administrative group means
    // that the account was added to a group the setup policy excludes.
    private static bool IsForbidden(SecurityIdentifier group)
    {
        string sid = group.Value;
        return sid == "S-1-5-18" || sid == "S-1-5-114"
            || sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            || (sid.StartsWith("S-1-5-32-", StringComparison.Ordinal) && sid != BuiltinUsers);
    }

    private static TokenFacts ReadProcessToken()
    {
        SafeTokenHandle token;
        if (!OpenProcessToken(GetCurrentProcess(), TokenQuery, out token)) throw new InvalidOperationException();
        using (token)
        {
            return new TokenFacts(Read(token, TokenUser, ParseUser), Read(token, TokenGroups, ParseGroups),
                Read(token, TokenPrivileges, ParsePrivileges));
        }
    }

    private static T Read<T>(SafeTokenHandle token, int kind, Func<IntPtr, int, T> parse)
    {
        int length;
        if (GetTokenInformation(token, kind, IntPtr.Zero, 0, out length) || length <= 0 || length > 65536)
            throw new InvalidOperationException();
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            int written;
            if (!GetTokenInformation(token, kind, buffer, length, out written) || written > length)
                throw new InvalidOperationException();
            return parse(buffer, written);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public static SecurityIdentifier ParseUser(IntPtr buffer, int length)
    {
        Require(length >= 16);
        return ReadSid(buffer, length, 0);
    }

    public static IList<SecurityIdentifier> ParseGroups(IntPtr buffer, int length)
    {
        int count = ReadCount(buffer, length, 8, 16);
        List<SecurityIdentifier> groups = new List<SecurityIdentifier>(count);
        for (int i = 0; i < count; i++) groups.Add(ReadSid(buffer, length, 8 + i * 16));
        return groups;
    }

    public static IList<long> ParsePrivileges(IntPtr buffer, int length)
    {
        int count = ReadCount(buffer, length, 4, 12);
        List<long> privileges = new List<long>(count);
        for (int i = 0; i < count; i++) privileges.Add(Marshal.ReadInt64(buffer, 4 + i * 12));
        return privileges;
    }

    private static int ReadCount(IntPtr buffer, int length, int header, int entry)
    {
        Require(length >= 4);
        int count = Marshal.ReadInt32(buffer);
        Require(count == 0 || (count > 0 && count <= (length - header) / entry));
        return count;
    }

    // The x64 structures hold absolute pointers back into the same buffer.
    private static SecurityIdentifier ReadSid(IntPtr buffer, int length, int pointerOffset)
    {
        long offset = Marshal.ReadIntPtr(buffer, pointerOffset).ToInt64() - buffer.ToInt64();
        Require(offset >= 0 && offset <= length - 8);
        int size = 8 + 4 * Marshal.ReadByte(buffer, (int)offset + 1);
        Require(size <= length - offset);
        byte[] sid = new byte[size];
        Marshal.Copy(new IntPtr(buffer.ToInt64() + offset), sid, 0, size);
        return new SecurityIdentifier(sid, 0);
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Malformed token information.");
    }
}
