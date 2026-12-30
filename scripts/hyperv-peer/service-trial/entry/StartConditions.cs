using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

// How the manager has to be started. Queries only; whatever differs is refused, never corrected.
// The runtime reads its variables and configuration before any of this runs, so these checks find
// a wrong start but cannot undo one. A clean start is the duty of whoever starts the manager.
internal static class StartConditions
{
    private const ushort NotWow64 = 0, Amd64 = 0x8664;
    private const int TokenQuery = 0x8, TokenElevationType = 18, ElevationTypeFull = 2;
    private const int StandardOutput = -11;
    private const int Capacity = 1024;

    private sealed class TokenHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private TokenHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetConsoleMode(IntPtr output, out int mode);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out TokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool GetTokenInformation(TokenHandle token, int kind, out int value, int size, out int needed);
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool CheckTokenMembership(IntPtr token, byte[] sid, out bool member);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int GetModuleFileNameW(IntPtr module, StringBuilder path, int capacity);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int GetCurrentDirectoryW(int capacity, StringBuilder path);
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int GetSystemDirectoryW(StringBuilder path, int capacity);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetEnvironmentStringsW();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool FreeEnvironmentStringsW(IntPtr block);

    // The native machine too: an x64 program also runs in the emulation of Windows on ARM.
    public static void RequirePlatform()
    {
        ushort process, native;
        TrialPolicy.Require(IntPtr.Size == 8 && IsWow64Process2(GetCurrentProcess(), out process, out native)
            && process == NotWow64 && native == Amd64);
    }

    // The full token of a consent, with the administrators enabled. SYSTEM has no such pair of tokens.
    public static void RequireElevation()
    {
        TokenHandle token;
        bool opened = OpenProcessToken(GetCurrentProcess(), TokenQuery, out token);
        using (token)
        {
            int type, needed;
            TrialPolicy.Require(opened && !token.IsInvalid
                && GetTokenInformation(token, TokenElevationType, out type, 4, out needed) && needed == 4 && type == ElevationTypeFull);
        }
        SecurityIdentifier administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        byte[] sid = new byte[administrators.BinaryLength];
        administrators.GetBinaryForm(sid, 0);
        bool member;
        TrialPolicy.Require(CheckTokenMembership(IntPtr.Zero, sid, out member) && member);
    }

    // Without a usable output the runtime discards what is written and reports no error.
    public static void RequireConsole()
    {
        int mode;
        TrialPolicy.Require(GetConsoleMode(GetStdHandle(StandardOutput), out mode));
    }

    // Exactly these variables, so that no list of dangerous ones has to be complete.
    public static void RequireEnvironment(string directory)
    {
        string system = Text(GetSystemDirectoryW);
        int end = system.LastIndexOf('\\');
        TrialPolicy.Require(end > 2 && system[1] == ':');
        string windows = system.Substring(0, end);
        Dictionary<string, string> expected = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
            { "SystemRoot", windows }, { "windir", windows },
            // The registry is expected to name the directory of the profiles relative to this one.
            { "SystemDrive", windows.Substring(0, 2) },
            { "PATH", system + ";" + windows }, { "TEMP", directory }, { "TMP", directory },
        };
        IDictionary<string, string> actual = ReadEnvironment();
        TrialPolicy.Require(actual.Count == expected.Count);
        foreach (KeyValuePair<string, string> variable in expected)
        {
            string value;
            TrialPolicy.Require(actual.TryGetValue(variable.Key, out value) && SamePath(value, variable.Value));
        }
    }

    // Read from Windows itself, so that a name that occurs twice is seen.
    private static IDictionary<string, string> ReadEnvironment()
    {
        Dictionary<string, string> variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        IntPtr block = GetEnvironmentStringsW();
        TrialPolicy.Require(block != IntPtr.Zero);
        try
        {
            IntPtr next = block;
            while (true)
            {
                string entry = Marshal.PtrToStringUni(next);
                if (entry.Length == 0) return variables;
                next = new IntPtr(next.ToInt64() + (entry.Length + 1) * 2);
                // "=C:=C:\..." is how Windows keeps the current directory of a drive.
                if (entry[0] == '=') continue;
                int separator = entry.IndexOf('=');
                TrialPolicy.Require(separator > 0);
                variables.Add(entry.Substring(0, separator), entry.Substring(separator + 1)); // Throws for a second one.
            }
        }
        finally { FreeEnvironmentStringsW(block); }
    }

    public static string ProgramPath()
    {
        return Text(delegate(StringBuilder path, int capacity) { return GetModuleFileNameW(IntPtr.Zero, path, capacity); });
    }

    public static string CurrentDirectory()
    {
        return Text(delegate(StringBuilder path, int capacity) { return GetCurrentDirectoryW(capacity, path); });
    }

    public static bool SamePath(string left, string right) { return string.Equals(left, right, StringComparison.OrdinalIgnoreCase); }

    private static string Text(Func<StringBuilder, int, int> read)
    {
        StringBuilder text = new StringBuilder(Capacity);
        int length = read(text, Capacity);
        TrialPolicy.Require(length > 0 && length < Capacity);
        return text.ToString();
    }
}
