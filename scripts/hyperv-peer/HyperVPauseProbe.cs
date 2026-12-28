using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Check the pause policy on one new, unbound socket only. No VM operations.
public static class HyperVPauseProbe
{
    [DllImport("Ws2_32.dll")] private static extern int WSAStartup(ushort version, IntPtr data);
    [DllImport("Ws2_32.dll")] private static extern int WSACleanup();
    [DllImport("Ws2_32.dll")] private static extern int WSAGetLastError();
    [DllImport("Ws2_32.dll")] private static extern UIntPtr socket(int family, int type, int protocol);
    [DllImport("Ws2_32.dll")] private static extern int setsockopt(UIntPtr handle, int level, int option, ref uint value, int size);
    [DllImport("Ws2_32.dll")] private static extern int getsockopt(UIntPtr handle, int level, int option, ref uint value, ref int size);
    [DllImport("Ws2_32.dll")] private static extern int closesocket(UIntPtr handle);

    private const int Raw = 1, ConnectedSuspend = 4;

    private static bool Observe(UIntPtr handle, out string report)
    {
        uint value = 0xA5A5A5A5;
        int size = sizeof(uint);
        if (getsockopt(handle, Raw, ConnectedSuspend, ref value, ref size) != 0)
        {
            report = "read-error-" + WSAGetLastError();
            return false;
        }
        report = "length:" + size + ",buffer:0x" + value.ToString("X8");
        return true;
    }

    public static string Check()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return "unsupported";
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return "standard-user-required";
        }
        IntPtr data = Marshal.AllocHGlobal(512);
        int status;
        try { status = WSAStartup(0x0202, data); }
        finally { Marshal.FreeHGlobal(data); }
        if (status != 0) return "startup-error-" + status;
        string result;
        int? close = null;
        int cleanup;
        try
        {
            UIntPtr handle = socket(34, 1, 1);
            if (handle == new UIntPtr(UInt64.MaxValue)) result = "socket-error-" + WSAGetLastError();
            else
            {
                try
                {
                    // Positive control on a disposable unbound socket only. The
                    // previous zero-only observation returned a length of zero.
                    uint enable = 1, disable = 0;
                    string enabled, disabled;
                    if (setsockopt(handle, Raw, ConnectedSuspend, ref enable, sizeof(uint)) != 0)
                        result = "enable-error-" + WSAGetLastError();
                    else if (!Observe(handle, out enabled)) result = "enabled=" + enabled;
                    else if (setsockopt(handle, Raw, ConnectedSuspend, ref disable, sizeof(uint)) != 0)
                        result = "enabled=" + enabled + " disable-error-" + WSAGetLastError();
                    else
                    {
                        Observe(handle, out disabled);
                        result = "enabled=" + enabled + " disabled=" + disabled;
                    }
                }
                finally { close = closesocket(handle); }
            }
        }
        finally { cleanup = WSACleanup(); }
        return result + " close=" + (close.HasValue ? close.Value.ToString() : "not-opened") + " cleanup=" + cleanup;
    }
}
