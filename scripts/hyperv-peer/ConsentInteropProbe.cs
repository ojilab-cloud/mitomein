using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Probe only the Windows desktop activation factory. No consent method,
// window, prompt, registration, sign-in or key API is invoked.
public static class ConsentInteropProbe
{
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int RoInitialize(int type);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern void RoUninitialize();
    [DllImport("combase.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string text, int length, out IntPtr value);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int WindowsDeleteString(IntPtr value);
    [DllImport("combase.dll", ExactSpelling = true)]
    private static extern int RoGetActivationFactory(IntPtr name, ref Guid iid, out IntPtr factory);

    [STAThread]
    public static int Main()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return 2;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
        }
        int hr = RoInitialize(0);
        Console.WriteLine("initialize=0x{0:X8}", hr);
        if (hr < 0) return 3;
        try
        {
            const string name = "Windows.Security.Credentials.UI.UserConsentVerifier";
            IntPtr text;
            hr = WindowsCreateString(name, name.Length, out text);
            if (hr < 0) return 4;
            try
            {
                // Windows SDK UserConsentVerifierInterop.h: IUserConsentVerifierInterop.
                Guid iid = new Guid("39E050C3-4E74-441A-8DC0-B81104DF949C");
                IntPtr factory;
                hr = RoGetActivationFactory(text, ref iid, out factory);
                if (hr >= 0 && factory != IntPtr.Zero) Marshal.Release(factory);
                Console.WriteLine("desktopInterop=0x{0:X8} nonNull={1}", hr, factory != IntPtr.Zero);
                return hr == 0 && factory != IntPtr.Zero ? 0 : 5;
            }
            finally { WindowsDeleteString(text); }
        }
        finally { RoUninitialize(); }
    }
}
