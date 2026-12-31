using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

using System.Windows.Forms;

// One Windows verification of the person running this process. It needs a press in the owner
// window. Main is the local desktop trial; service-use/confirm calls Verify. The result means
// something to another process only if that process started and protected this one itself.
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

    // SDK UserConsentVerifierInterop.h and windows.security.credentials.ui.h.
    // IInspectable occupies slots 0..5. The first desktop method is slot 6;
    // IAsyncInfo.Status follows Id, and GetResults follows put/get_Completed.
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int Request(IntPtr self, IntPtr window, IntPtr message, ref Guid iid, out IntPtr operation);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ReadValue(IntPtr self, out int value);
    private static Delegate Method(IntPtr pointer, int slot, Type type)
    {
        return Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(pointer), slot * IntPtr.Size), type);
    }

    // The raw verification result for 13, the HRESULT for 11 and 14.
    internal static int Detail;

    private static int VerifyOnce(IntPtr factory, string title, string prompt, string message, int seconds)
    {
        IntPtr operation = IntPtr.Zero, info = IntPtr.Zero;
        int exit = 10; // No request, cancelled locally, or no result.
        using (Form form = new Form())
        using (Timer timer = new Timer())
        {
            form.Text = title;
            form.Width = 540;
            form.Height = 160;
            form.StartPosition = FormStartPosition.CenterScreen;
            Button button = new Button { Dock = DockStyle.Fill, Text = prompt };
            form.Controls.Add(button);
            // Windows does not give the foreground to a window that a service had started.
            form.TopMost = true;
            bool attempted = false;
            var elapsed = new System.Diagnostics.Stopwatch();
            timer.Interval = 250;
            button.Click += delegate {
                if (attempted || !form.IsHandleCreated || Form.ActiveForm != form) return;
                attempted = true;
                button.Enabled = false;
                button.Text = "Waiting for Windows";
                form.TopMost = false; // Must not cover the Windows prompt.
                try
                {
                    IntPtr text;
                    Marshal.ThrowExceptionForHR(WindowsCreateString(message, message.Length, out text));
                    try
                    {
                        Guid result = new Guid("fd596ffd-2318-558f-9dbe-d21df43764a5");
                        int hr = ((Request)Method(factory, 6, typeof(Request)))(factory, form.Handle, text, ref result, out operation);
                        Console.WriteLine("request=0x{0:X8}", hr);
                        Marshal.ThrowExceptionForHR(hr);
                    }
                    finally { WindowsDeleteString(text); }
                    if (operation == IntPtr.Zero) throw new InvalidOperationException();
                    Guid asyncInfo = new Guid("00000036-0000-0000-c000-000000000046");
                    Marshal.ThrowExceptionForHR(Marshal.QueryInterface(operation, ref asyncInfo, out info));
                    elapsed.Start();
                    timer.Start();
                }
                catch (Exception e) { Console.WriteLine("requestError=0x{0:X8}", e.HResult); Detail = e.HResult; exit = 11; form.Close(); }
            };
            timer.Tick += delegate {
                timer.Stop();
                try
                {
                    int status;
                    Marshal.ThrowExceptionForHR(((ReadValue)Method(info, 7, typeof(ReadValue)))(info, out status));
                    if (status == 0 && elapsed.Elapsed.TotalSeconds < seconds) { timer.Start(); return; }
                    Console.WriteLine("asyncStatus={0}", status);
                    exit = 12;
                    if (status == 1)
                    {
                        int result;
                        Marshal.ThrowExceptionForHR(((ReadValue)Method(operation, 8, typeof(ReadValue)))(operation, out result));
                        Console.WriteLine("verificationResult={0}", result);
                        Detail = result;
                        exit = result == 0 ? 0 : 13;
                    }
                }
                catch (Exception e) { Console.WriteLine("resultError=0x{0:X8}", e.HResult); Detail = e.HResult; exit = 14; }
                form.Close();
            };
            try { Application.Run(form); return exit; }
            finally
            {
                timer.Stop();
                if (info != IntPtr.Zero) Marshal.Release(info);
                if (operation != IntPtr.Zero) Marshal.Release(operation);
            }
        }
    }

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length != 1 || args[0] != "--local-verification-once") return 2;
        return Verify("Mitomein #98 - local test only",
            "Request Windows verification ONCE\r\nNo enrollment or access. Close to skip.",
            "Mitomein #98 local test only - no enrollment or access", 120);
    }

    // Zero only if Windows verified the person. Needs an STA thread.
    internal static int Verify(string title, string prompt, string message, int seconds)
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
                if (hr != 0 || factory == IntPtr.Zero) return 5;
                try { return VerifyOnce(factory, title, prompt, message, seconds); }
                finally { Marshal.Release(factory); }
            }
            finally { WindowsDeleteString(text); }
        }
        finally { RoUninitialize(); }
    }
}
