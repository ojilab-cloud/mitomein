using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Windows 11 x64 only. Query the calling session; never enumerate sessions or
// marshal the station, account and domain name buffers into managed strings.
public static class CurrentSessionProbe
{
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info,
        out IntPtr data, out int bytes);
    [DllImport("wtsapi32.dll", ExactSpelling = true)]
    private static extern void WTSFreeMemory(IntPtr data);

    public static string Check()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return "unsupported";
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return "standard-user-required";
        }
        using (Process current = Process.GetCurrentProcess())
        {
            int ownSession = current.SessionId;
            if (ownSession <= 0) return "not-interactive";
            IntPtr data;
            int bytes;
            // WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx.
            if (!WTSQuerySessionInformationW(IntPtr.Zero, -1, 25, out data, out bytes))
                return "query-error-" + Marshal.GetLastWin32Error();
            try
            {
                // WTSINFOEXW: DWORD Level + padding, then WTSINFOEX_LEVEL1_W.
                // Skip 33+21+18 WCHARs after three DWORDs and align to LARGE_INTEGER.
                const int start = 8, logon = start + 160, now = logon + 4 * 8;
                if (data == IntPtr.Zero || bytes < now + 8 || Marshal.ReadInt32(data) != 1) return "unexpected-layout";
                if (Marshal.ReadInt32(data, start) != ownSession) return "session-mismatch";
                bool active = Marshal.ReadInt32(data, start + 4) == 0;
                int flags = Marshal.ReadInt32(data, start + 8);
                long since = Marshal.ReadInt64(data, logon), observed = Marshal.ReadInt64(data, now);
                bool ordered = since > 0 && observed >= since && observed <= DateTime.UtcNow.ToFileTimeUtc();
                return "sameSession=True active=" + active + " lockFlagKnown=" + (flags == 0 || flags == 1)
                    + " logonTimeOrdered=" + ordered;
            }
            finally { WTSFreeMemory(data); }
        }
    }
}
