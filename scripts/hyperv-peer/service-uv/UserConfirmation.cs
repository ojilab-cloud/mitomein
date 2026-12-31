using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Threading;

/// <summary>Has Windows verify the person in one console logon. LocalSystem starts the fixed
/// application beside the service with that logon's own token and keeps the process handle. Only
/// the exit code read from this handle counts; no message, name or process ID is accepted.</summary>
internal static class UserConfirmation
{
    internal const uint Confirmed = 0;
    internal const uint TimedOut = 0xE0980045;
    internal const uint LogonChanged = 0xE0980046;
    internal const uint NotConfirmed = 0xE0980100; // Plus the exit code of the application.
    internal const uint NotStarted = 0xE0990000;   // Plus the Win32 error.

    // Users may read and run this folder; only administrators may change it.
    internal const string Application = @"confirm\MitomeinConfirm.exe";
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(10); // Includes noticing the window.

    // TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY and TOKEN_ADJUST_DEFAULT.
    private const int TokenAccess = 1 | 2 | 8 | 0x80;
    private const int SecurityIdentification = 1, TokenPrimary = 1, TokenIntegrityLevel = 25, GroupIntegrity = 0x20;
    private const uint WaitEnded = 0, WaitTimeout = 0x102;
    private static readonly byte[] HighIntegrity = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x30, 0, 0 }; // S-1-16-12288

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string Reserved, Desktop, Title;
        public int X, Y, Width, Height, Columns, Rows, Fill, Flags;
        public short Show, ReservedLength;
        public IntPtr ReservedData, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation { public IntPtr Process, Thread; public int ProcessId, ThreadId; }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool DuplicateTokenEx(LogonToken token, int access, IntPtr attributes, int level, int type, out LogonToken copy);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetTokenInformation(LogonToken token, int item, IntPtr value, int length);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessAsUserW(LogonToken token, string application, StringBuilder command,
        ref SecurityAttributes process, ref SecurityAttributes thread, bool inherit, int flags, IntPtr environment, string directory,
        ref StartupInfo startup, out ProcessInformation created);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, int milliseconds);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Returns Confirmed only if Windows verified the person. The caller must have
    /// read the logon itself, and must read it again afterwards.</summary>
    public static uint Ask(WindowsLogon logon, CancellationToken stop)
    {
        IntPtr process;
        try { process = Start(logon); }
        catch (LogonRefusedException) { return LogonChanged; }
        catch (Win32Exception e) { return NotStarted | (uint)(e.NativeErrorCode & 0xffff); }
        try
        {
            Stopwatch waited = Stopwatch.StartNew();
            uint state, code;
            while ((state = WaitForSingleObject(process, 250)) == WaitTimeout && !stop.IsCancellationRequested && waited.Elapsed < Limit) { }
            if (state != WaitEnded || !GetExitCodeProcess(process, out code))
            {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 5000); // Its file stays in use until it has ended.
                return TimedOut;
            }
            if (code == UserConfirmationExit.Verified) return Confirmed;
            // A larger value is the HRESULT or NTSTATUS that ended the application; keep it for diagnosis.
            return code < 0x100 ? NotConfirmed | code : code;
        }
        finally { CloseHandle(process); }
    }

    private static IntPtr Start(WindowsLogon logon)
    {
        LogonToken token, own;
        Check(ConsoleLogon.WTSQueryUserToken(logon.SessionId, out token));
        using (token)
        {
            LogonRefusedException.Require(logon.IsSameLogon(token.ReadLogon(logon.SessionId, (human, user, domain) => true)), LogonRefusal.Changed);
            Check(DuplicateTokenEx(token, TokenAccess, IntPtr.Zero, SecurityIdentification, TokenPrimary, out own));
        }
        using (own)
        {
            // Other programs of the same person run at medium integrity. Windows then keeps them from
            // hooking the window, sending it input, and writing to threads the application creates.
            RaiseIntegrity(own);
            // They may see that the process exists, as with an elevated one, but not end or change it.
            string system = "O:SYG:SYD:P(A;;GA;;;SY)(A;;", person = ";;;" + logon.Human.Value + ")";
            IntPtr process = IntPtr.Zero, thread = IntPtr.Zero;
            try
            {
                process = Descriptor(system + "0x101000" + person); // QUERY_LIMITED_INFORMATION and SYNCHRONIZE.
                thread = Descriptor(system + "0x100800" + person);
                return Create(own, process, thread);
            }
            finally
            {
                Marshal.FreeHGlobal(process);
                Marshal.FreeHGlobal(thread);
            }
        }
    }

    private static IntPtr Create(LogonToken token, IntPtr processDescriptor, IntPtr threadDescriptor)
    {
        string application = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Application);
        SecurityAttributes process = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = processDescriptor };
        SecurityAttributes thread = process;
        thread.Descriptor = threadDescriptor;
        StartupInfo startup = new StartupInfo { Size = Marshal.SizeOf(typeof(StartupInfo)), Desktop = @"winsta0\default" };
        ProcessInformation created;
        // No environment means that of the service. The person's own could name a CLR profiler,
        // which any of their programs can set and which would run inside the application.
        Check(CreateProcessAsUserW(token, application, new StringBuilder("\"" + application + "\""), ref process, ref thread, false, 0,
            IntPtr.Zero, Environment.SystemDirectory, ref startup, out created));
        CloseHandle(created.Thread);
        return created.Process;
    }

    // TOKEN_MANDATORY_LABEL: SID pointer, attributes and padding, then the SID.
    private static void RaiseIntegrity(LogonToken token)
    {
        int length = 16 + HighIntegrity.Length;
        IntPtr label = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.WriteIntPtr(label, IntPtr.Add(label, 16));
            Marshal.WriteInt64(label, 8, GroupIntegrity);
            Marshal.Copy(HighIntegrity, 0, IntPtr.Add(label, 16), HighIntegrity.Length);
            Check(SetTokenInformation(token, TokenIntegrityLevel, label, length));
        }
        finally { Marshal.FreeHGlobal(label); }
    }

    private static IntPtr Descriptor(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        IntPtr copy = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, copy, bytes.Length);
        return copy;
    }

    // Must directly follow the call, or the error is lost.
    private static void Check(bool succeeded) { if (!succeeded) throw new Win32Exception(Marshal.GetLastWin32Error()); }
}
