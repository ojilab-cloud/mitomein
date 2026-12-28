using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

using System.Diagnostics;
using Microsoft.Win32.SafeHandles;

// Only the current process and the child just started here. No PID input,
// token duplication, impersonation, identifier output or comparison over IPC.
public static class LogonTokenProbe
{
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int capacity, out int written);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, int access, out SafeTokenHandle token);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);
    private sealed class SafeTokenHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeTokenHandle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    private static string Inspect(IntPtr token, int kind, out long value)
    {
        value = 0;
        int length;
        if (GetTokenInformation(token, kind, IntPtr.Zero, 0, out length)) return "unexpected-size";
        int error = Marshal.GetLastWin32Error();
        if (error != 122) return "size-error-" + error;
        if (length < 16 || length > 65536) return "size-out-of-range";
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            int written;
            if (!GetTokenInformation(token, kind, buffer, length, out written))
                return "read-error-" + Marshal.GetLastWin32Error();
            if (written < 16 || written > length) return "invalid-length";
            // TOKEN_STATISTICS starts with TokenId then AuthenticationId (two LUIDs).
            if (kind == 10)
            {
                value = Marshal.ReadInt64(buffer, 8);
                return value != 0 ? "present" : "zero";
            }
            // x64 TOKEN_GROUPS: count, padding, SID_AND_ATTRIBUTES (pointer, flags).
            if (written < 24 || Marshal.ReadInt32(buffer) != 1) return "not-single";
            const uint logonId = 0xc0000000;
            if ((unchecked((uint)Marshal.ReadInt32(buffer, 16)) & logonId) != logonId) return "missing-flags";
            long offset = Marshal.ReadIntPtr(buffer, 8).ToInt64() - buffer.ToInt64();
            if (offset < 24 || offset > written - 20) return "invalid-sid-range";
            // Validate the S-1-5-5 prefix before comparing the two remaining subauthorities.
            byte[] prefix = { 1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0 };
            for (int i = 0; i < prefix.Length; i++)
                if (Marshal.ReadByte(buffer, (int)offset + i) != prefix[i]) return "other-prefix";
            value = Marshal.ReadInt64(buffer, (int)offset + prefix.Length);
            return "one";
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static int Compare(IntPtr parent, IntPtr child)
    {
        long a, b, c, d;
        if (Inspect(parent, 28, out a) != "one" || Inspect(child, 28, out b) != "one"
            || Inspect(parent, 10, out c) != "present" || Inspect(child, 10, out d) != "present")
            return 3;
        Console.WriteLine("sameLogonSid={0} sameAuthenticationId={1}", a == b, c == d);
        return a == b && c == d ? 0 : 1;
    }

    public static int Main(string[] args)
    {
        string stage = "platform";
        try
        {
            if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return 2;
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
                if (args.Length != 0)
                {
                    if (args.Length != 1 || args[0] != "--hold" || !Console.IsInputRedirected) return 2;
                    Console.ReadLine();
                    return 0;
                }
                stage = "start-child";
                var start = new ProcessStartInfo(typeof(LogonTokenProbe).Assembly.Location, "--hold") {
                    UseShellExecute = false, RedirectStandardInput = true, CreateNoWindow = true,
                };
                using (Process child = Process.Start(start))
                {
                    int result;
                    try
                    {
                        stage = "query-child";
                        SafeTokenHandle token;
                        if (!OpenProcessToken(child.Handle, 8, out token)) return 4; // TOKEN_QUERY only
                        using (token)
                        {
                            stage = "compare";
                            result = Compare(identity.Token, token.DangerousGetHandle());
                            GC.KeepAlive(token);
                        }
                    }
                    finally { child.StandardInput.Close(); }
                    stage = "child-exit";
                    if (!child.WaitForExit(10000) || child.ExitCode != 0) return 5;
                    return result;
                }
            }
        }
        catch { Console.WriteLine("stopped=" + stage); return 6; }
    }
}
