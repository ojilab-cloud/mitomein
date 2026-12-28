using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Test one short-lived listener on a fresh, unregistered service GUID.
// Close immediately after listen. No accept, connect, send or receive.
public static class HyperVBindProbe
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Address
    {
        public ushort Family, Reserved;
        public Guid VmId, ServiceId;
    }

    [DllImport("Ws2_32.dll")] private static extern int WSAStartup(ushort version, IntPtr data);
    [DllImport("Ws2_32.dll")] private static extern int WSACleanup();
    [DllImport("Ws2_32.dll")] private static extern int WSAGetLastError();
    [DllImport("Ws2_32.dll")] private static extern UIntPtr socket(int family, int type, int protocol);
    [DllImport("Ws2_32.dll")] private static extern int bind(UIntPtr handle, ref Address address, int length);
    [DllImport("Ws2_32.dll")] private static extern int listen(UIntPtr handle, int backlog);
    [DllImport("Ws2_32.dll")] private static extern int closesocket(UIntPtr handle);

    public static string Check()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return "unsupported";
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return "standard-user-required";
        }
        var address = new Address { Family = 34, VmId = Guid.Empty, ServiceId = Guid.NewGuid() };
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
                    if (bind(handle, ref address, Marshal.SizeOf(typeof(Address))) != 0)
                        result = "bind-error-" + WSAGetLastError();
                    else result = listen(handle, 1) == 0 ? "listened" : "listen-error-" + WSAGetLastError();
                }
                finally { close = closesocket(handle); }
            }
        }
        finally { cleanup = WSACleanup(); }
        return result + " close=" + (close.HasValue ? close.Value.ToString() : "not-opened") + " cleanup=" + cleanup;
    }
}
