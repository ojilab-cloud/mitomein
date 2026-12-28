using System;
using System.Runtime.InteropServices;
using System.Threading;

// Entry point for the fixed own-process service. It has no installer, interactive mode,
// arguments, configuration, communication or key operation.
internal static class ServiceHost
{
    private const int ControlStop = 1, ControlInterrogate = 4, ControlShutdown = 5;
    private const int AcceptStopAndShutdown = 1 | 4;
    private const int CallNotImplemented = 120, ServiceSpecificError = 1066;
    private const int NotStarted = 2;
    private static readonly TimeSpan ProviderLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(20);
    // Provisional: the duration of a real TPM signature has not been measured.
    private static readonly TimeSpan SigningLimit = TimeSpan.FromSeconds(30);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int Type, State, Accepted, ExitCode;
        public uint SpecificExitCode;
        public int CheckPoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceTableEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string Name;
        public ServiceMain Main;
    }

    private delegate void ServiceMain(int count, IntPtr arguments);
    private delegate int ControlHandler(int control, int eventType, IntPtr eventData, IntPtr context);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntry[] table);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(string name, ControlHandler handler, IntPtr context);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetServiceStatus(IntPtr handle, ref ServiceStatus status);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    public static int Main()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return NotStarted;
        return Dispatch(ServiceIdentity.Check, WaitForStop, Abandon, ProviderLimit, StopLimit, SigningLimit) ? 0 : NotStarted;
    }

    // The only work of the built service. The registration worker is not compiled into it:
    // there is no approved key, signer or trusted configuration to construct one with.
    internal static uint WaitForStop(CancellationToken stop, ServiceLifecycle.SigningWindow signing)
    {
        stop.WaitHandle.WaitOne();
        return StopCode.None;
    }

    // Returns false when SCM did not start this process.
    internal static bool Dispatch(Func<uint> checkIdentity,
        Func<CancellationToken, ServiceLifecycle.SigningWindow, uint> serve,
        Action abandon, TimeSpan providerLimit, TimeSpan stopLimit, TimeSpan signingLimit)
    {
        ControlHandler handler = null; // SCM keeps this pointer until the dispatcher returns.
        ServiceMain main = delegate
        {
            try
            {
                IntPtr handle = IntPtr.Zero;
                ServiceLifecycle lifecycle = new ServiceLifecycle(
                    delegate(ServiceState state, uint code) { return Report(handle, state, code, stopLimit); },
                    checkIdentity, ProviderReachability.Check, serve, abandon,
                    providerLimit, stopLimit, signingLimit);
                handler = delegate(int control, int eventType, IntPtr data, IntPtr context)
                {
                    if (control == ControlStop || control == ControlShutdown) lifecycle.RequestStop();
                    else if (control != ControlInterrogate) return CallNotImplemented;
                    return 0;
                };
                handle = RegisterServiceCtrlHandlerExW(HyperVHostSetupPolicy.ServiceName, handler, IntPtr.Zero);
                if (handle == IntPtr.Zero) abandon();
                else lifecycle.Run();
            }
            // An exception must not cross into native code or leave a stale RUNNING state.
            catch (Exception) { abandon(); }
        };
        ServiceTableEntry[] table = {
            new ServiceTableEntry { Name = HyperVHostSetupPolicy.ServiceName, Main = main },
            new ServiceTableEntry(),
        };
        bool dispatched = StartServiceCtrlDispatcherW(table);
        GC.KeepAlive(main);
        GC.KeepAlive(handler);
        return dispatched;
    }

    private static bool Report(IntPtr handle, ServiceState state, uint code, TimeSpan stopLimit)
    {
        bool pending = state == ServiceState.StartPending || state == ServiceState.StopPending;
        ServiceStatus status = new ServiceStatus {
            Type = HyperVHostSetupPolicy.ServiceOwnProcess,
            State = (int)state,
            Accepted = state == ServiceState.Running ? AcceptStopAndShutdown : 0,
            ExitCode = code == StopCode.None ? 0 : ServiceSpecificError,
            SpecificExitCode = code,
            CheckPoint = pending ? 1 : 0,
            WaitHint = pending ? (int)stopLimit.TotalMilliseconds + 5000 : 0,
        };
        return SetServiceStatus(handle, ref status);
    }

    // SCM records the missing STOPPED report as an unexpected termination.
    private static void Abandon()
    {
        TerminateProcess(GetCurrentProcess(), StopCode.Abandoned);
    }
}
