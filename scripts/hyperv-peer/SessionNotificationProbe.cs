using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows.Forms;

// No session changes or event capture. Test registration and immediate release
// on a process-owned, hidden top-level window for this session alone.
public static class SessionNotificationProbe
{
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSRegisterSessionNotification(IntPtr window, uint flags);
    [DllImport("wtsapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WTSUnRegisterSessionNotification(IntPtr window);

    [STAThread]
    public static int Main()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return 2;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
        }
        using (Form hidden = new Form())
        {
            IntPtr window = hidden.Handle;
            if (!WTSRegisterSessionNotification(window, 0)) // NOTIFY_FOR_THIS_SESSION
            {
                Console.WriteLine("registerError={0}", Marshal.GetLastWin32Error());
                return 3;
            }
            if (!WTSUnRegisterSessionNotification(window))
            {
                Console.WriteLine("registered=True unregisterError={0}", Marshal.GetLastWin32Error());
                return 4;
            }
            Console.WriteLine("registered=True unregistered=True");
            return 0;
        }
    }
}
