using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

internal sealed class RegistryKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public RegistryKeyHandle() : base(true) { }
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int RegCloseKey(IntPtr key);
    protected override bool ReleaseHandle() { return RegCloseKey(handle) == 0; }
}

internal sealed class PolicyHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public PolicyHandle() : base(true) { }
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int LsaClose(IntPtr policy);
    protected override bool ReleaseHandle() { return LsaClose(handle) == 0; }
}

// The read-only Windows calls. No access mask here allows a change.
internal static class HostQueries
{
    public const int Success = 0, ServiceDoesNotExist = 1060, ServiceMarkedForDelete = 1072;
    private const int FileNotFound = 2;
    private const int ConnectToManager = 1, QueryServiceStatus = 4;
    // KEY_QUERY_VALUE | KEY_WOW64_64KEY
    private const int ReadKey = 0x101;
    // POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES
    private const int ReadPolicy = 0x801;
    private const int NoMoreEntries = unchecked((int)0x8000001A);
    private const int RegistryDword = 4, FindDataSize = 592, MaximumHolders = 4096;
    private static readonly IntPtr LocalMachine = new IntPtr(unchecked((int)0x80000002));
    private static readonly IntPtr Users = new IntPtr(unchecked((int)0x80000003));

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CountedString
    {
        public ushort Length, MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)] public string Buffer;

        public CountedString(string value)
        {
            Length = checked((ushort)(value.Length * 2));
            MaximumLength = checked((ushort)(value.Length * 2 + 2));
            Buffer = value;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory, ObjectName;
        public int Attributes;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
    }

    private sealed class FindHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public FindHandle() : base(true) { }
        protected override bool ReleaseHandle() { return FindClose(handle); }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenSCManagerW(string machine, string database, int access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle manager, string name, int access);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyExW(IntPtr root, string path, int options, int access, out RegistryKeyHandle key);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegOpenKeyExW(RegistryKeyHandle parent, string path, int options, int access, out RegistryKeyHandle key);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RegQueryValueExW(RegistryKeyHandle key, string name, IntPtr reserved, out int type, out int data, ref int size);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int LsaOpenPolicy(IntPtr system, [In] ref ObjectAttributes attributes, int access, out PolicyHandle policy);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int LsaEnumerateAccountsWithUserRight(PolicyHandle policy, [In] ref CountedString right, out IntPtr buffer, out int count);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern int LsaFreeMemory(IntPtr buffer);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int RtlCreateServiceSid([In] ref CountedString name, [Out] byte[] sid, ref int length);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern bool GetProfilesDirectoryW(StringBuilder path, ref int size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern FindHandle FindFirstFileW(string pattern, [Out] byte[] data);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool FindClose(IntPtr handle);

    // Closes the service again at once: an open handle would itself delay a pending deletion.
    public static int OpenService(string name)
    {
        using (ServiceHandle manager = OpenSCManagerW(null, null, ConnectToManager))
        {
            Require(!manager.IsInvalid);
            using (ServiceHandle service = OpenServiceW(manager, name, QueryServiceStatus))
            {
                int error = Marshal.GetLastWin32Error();
                if (!service.IsInvalid) return Success;
                Require(error != Success);
                return error;
            }
        }
    }

    // Must exist. A child looked up by its full path would seem absent if the parent were missing.
    public static RegistryKeyHandle OpenLocalMachine(string path)
    {
        RegistryKeyHandle key;
        int status = RegOpenKeyExW(LocalMachine, path, 0, ReadKey, out key);
        if (status == Success && !key.IsInvalid) return key;
        key.Dispose();
        throw Unavailable();
    }

    public static Presence FindKey(RegistryKeyHandle parent, string name)
    {
        RegistryKeyHandle key;
        int status = RegOpenKeyExW(parent, name, 0, ReadKey, out key);
        using (key) return Interpret(status);
    }

    public static Presence FindUserHive(string name)
    {
        RegistryKeyHandle key;
        int status = RegOpenKeyExW(Users, name, 0, ReadKey, out key);
        using (key) return Interpret(status);
    }

    private static Presence Interpret(int status)
    {
        return status == Success ? Presence.Present : status == FileNotFound ? Presence.Absent : Presence.Unknown;
    }

    // False also covers a flag that cannot be read, so it is no evidence of the opposite.
    public static bool IsFlagSet(RegistryKeyHandle parent, string name, string flag)
    {
        RegistryKeyHandle key;
        int status = RegOpenKeyExW(parent, name, 0, ReadKey, out key);
        using (key)
        {
            int type, data, size = 4;
            return status == Success
                && RegQueryValueExW(key, flag, IntPtr.Zero, out type, out data, ref size) == Success
                && type == RegistryDword && size == 4 && data != 0;
        }
    }

    public static string DeriveServiceSid(string name)
    {
        CountedString text = new CountedString(name);
        byte[] sid = new byte[SecurityIdentifier.MaxBinaryLength];
        int length = sid.Length;
        Require(RtlCreateServiceSid(ref text, sid, ref length) == Success);
        return new SecurityIdentifier(sid, 0).Value;
    }

    public static string ReadProfilesDirectory()
    {
        int size = 260;
        StringBuilder path = new StringBuilder(size);
        Require(GetProfilesDirectoryW(path, ref size));
        string value = path.ToString();
        // Anything but a plain directory on a drive could make the search look in the wrong place.
        Require(value.Length > 3 && char.IsLetter(value[0]) && value[1] == ':' && value[2] == '\\'
            && value.IndexOfAny(new[] { '*', '?', '%', '/' }) < 0);
        return value;
    }

    // A missing directory gives another error than a directory without a match.
    public static Presence FindEntry(string directory, string prefix)
    {
        using (FindHandle found = FindFirstFileW(directory + "\\" + prefix + "*", new byte[FindDataSize]))
        {
            int error = Marshal.GetLastWin32Error();
            if (!found.IsInvalid) return Presence.Present;
            return error == FileNotFound ? Presence.Absent : Presence.Unknown;
        }
    }

    public static PolicyHandle OpenLocalPolicy()
    {
        ObjectAttributes attributes = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)) };
        PolicyHandle policy;
        int status = LsaOpenPolicy(IntPtr.Zero, ref attributes, ReadPolicy, out policy);
        if (status == Success && !policy.IsInvalid) return policy;
        policy.Dispose();
        throw Unavailable();
    }

    public static SecurityIdentifier[] ReadHolders(PolicyHandle policy, string right)
    {
        CountedString text = new CountedString(right);
        IntPtr buffer;
        int count;
        int status = LsaEnumerateAccountsWithUserRight(policy, ref text, out buffer, out count);
        try
        {
            if (status == NoMoreEntries) return new SecurityIdentifier[0];
            // Other success codes may stand for a partial list.
            Require(status == Success && buffer != IntPtr.Zero && count > 0 && count <= MaximumHolders);
            SecurityIdentifier[] holders = new SecurityIdentifier[count];
            for (int i = 0; i < count; i++)
            {
                IntPtr sid = Marshal.ReadIntPtr(buffer, i * IntPtr.Size);
                Require(sid != IntPtr.Zero);
                holders[i] = new SecurityIdentifier(sid);
            }
            return holders;
        }
        finally { if (buffer != IntPtr.Zero) LsaFreeMemory(buffer); }
    }

    private static void Require(bool condition) { if (!condition) throw Unavailable(); }

    // Without the name, SID or path that was looked up.
    private static InvalidOperationException Unavailable()
    {
        return new InvalidOperationException("Windows did not give a conclusive answer.");
    }
}
