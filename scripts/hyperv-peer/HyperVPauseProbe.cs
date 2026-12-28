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
    [DllImport("Ws2_32.dll")] private static extern int getsockopt(UIntPtr handle, int level, int option, out uint value, ref int size);
    [DllImport("Ws2_32.dll")] private static extern int closesocket(UIntPtr handle);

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
                    // Windows SDK shared/hvsocket.h: a nonzero ULONG requests
                    // connection survival across VM pause. Do not enable it.
                    const int raw = 1, connectedSuspend = 4;
                    uint requested = 0, observed;
                    int size = sizeof(uint);
                    if (setsockopt(handle, raw, connectedSuspend, ref requested, size) != 0)
                        result = "set-error-" + WSAGetLastError();
                    else if (getsockopt(handle, raw, connectedSuspend, out observed, ref size) != 0)
                        result = "set-ok read-error-" + WSAGetLastError();
                    else result = "set-ok readZero=" + (size == sizeof(uint) && observed == 0);
                }
                finally { close = closesocket(handle); }
            }
        }
        finally { cleanup = WSACleanup(); }
        return result + " close=" + (close.HasValue ? close.Value.ToString() : "not-opened") + " cleanup=" + cleanup;
    }
}
