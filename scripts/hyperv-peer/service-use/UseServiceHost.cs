using System;
using System.Runtime.InteropServices;
using System.Threading;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// Continues the numbers of StopCode, which belongs to the registration service.
internal static class UseStopCode
{
    public const uint SettingsInvalid = 0xE0980041;
    public const uint ListenerUnavailable = 0xE0980042;
    public const uint SignerFailed = 0xE0980043;
    public const uint UserLogonUnavailable = 0xE0980044; // Not signed in, unlocked, at the console.
    public const uint UserConfirmationTimeout = 0xE0980045;
    public const uint UserLogonChanged = 0xE0980046;
    public const uint UserNotConfirmed = 0xE0980100; // Plus the exit code of the application, below 0x100.
    public const uint UserConfirmationNotStarted = 0xE0990000; // Plus the Win32 error.
}

/// <summary>Entry point of the use-time service. It has the service name, and so the service SID, of
/// the registration service, but runs as LocalSystem. The registration entry is left as it is: it
/// neither accepts session changes nor contains a socket or a signer. This one cannot install itself
/// and takes no arguments. Each start asks the registered person once, before it listens.</summary>
internal static class UseServiceHost
{
    private const int ControlStop = 1, ControlInterrogate = 4, ControlShutdown = 5, ControlSessionChange = 14;
    private const int AcceptStop = 1, AcceptShutdown = 4, AcceptSessionChange = 0x80;
    private const int CallNotImplemented = 120, ServiceSpecificError = 1066;
    private const int NotStarted = 2;
    private static readonly TimeSpan ProviderLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(20);
    // A signature later than the 20 seconds of its connection is useless anyway.
    private static readonly TimeSpan SigningLimit = TimeSpan.FromSeconds(20);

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
        UseSettings settings;
        try { settings = UseSettings.Load(); }
        catch (Exception) { settings = null; } // Reported to SCM as the reason for stopping.

        LogonGeneration logons = new LogonGeneration(delegate { return LogonGeneration.ReadConsole(settings.Human); },
            UseRequestWorker.UnixSeconds);
        return Dispatch(delegate { return settings == null ? UseStopCode.SettingsInvalid : CheckIdentity(); },
            // Reached only when the settings, the identity and the provider were accepted.
            delegate(CancellationToken stop, ServiceLifecycle.SigningWindow window)
            {
                UseRequestWorker worker = new UseRequestWorker(settings.Registration, logons,
                    delegate(ServiceLifecycle.SigningWindow signing, GuestRuntimeBinding binding, Func<long> clock)
                    {
                        return RuntimeEvidenceSigner.Sign(signing, settings.KeyFingerprint, binding, clock);
                    });
                return Serve(logons, UserConfirmation.Ask, worker, stop, window);
            },
            logons, Abandon, ProviderLimit, StopLimit, SigningLimit) ? 0 : NotStarted;
    }

    // Asking comes after RUNNING, so SCM does not limit the time the person has, and before the
    // listener exists, so no request waits for it.
    internal static uint Serve(LogonGeneration logons, Func<WindowsLogon, CancellationToken, uint> ask, UseRequestWorker worker,
        CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        uint refused = logons.Confirm(delegate(WindowsLogon logon) { return ask(logon, stop); });
        if (stop.IsCancellationRequested) return StopCode.None;
        return refused != StopCode.None ? refused : worker.Run(stop, window);
    }

    internal static uint CheckIdentity()
    {
        try { return UseServiceIdentity.IsDedicatedSystemService() ? StopCode.None : StopCode.NotDedicatedAccount; }
        catch (Exception) { return StopCode.IdentityUnavailable; }
    }

    // Returns false when SCM did not start this process.
    internal static bool Dispatch(Func<uint> checkIdentity, Func<CancellationToken, ServiceLifecycle.SigningWindow, uint> serve,
        LogonGeneration logons, Action abandon, TimeSpan providerLimit, TimeSpan stopLimit, TimeSpan signingLimit)
    {
        ControlHandler handler = null; // SCM keeps this pointer until the dispatcher returns.
        ServiceMain main = delegate
        {
            try
            {
                IntPtr handle = IntPtr.Zero;
                ServiceLifecycle lifecycle = new ServiceLifecycle(
                    delegate(ServiceState state, uint code) { return Report(handle, state, code, stopLimit); },
                    checkIdentity, ProviderReachability.Check, serve, abandon, providerLimit, stopLimit, signingLimit);
                SessionChangeReceiver sessions = new SessionChangeReceiver(logons.SessionChanged, logons.SessionUnknown);
                handler = delegate(int control, int eventType, IntPtr data, IntPtr context)
                {
                    if (control == ControlSessionChange) return sessions.Handle(control, eventType, data, context);
                    if (control == ControlStop || control == ControlShutdown)
                    {
                        logons.Close(); // First, so that nothing is signed for this logon while stopping.
                        lifecycle.RequestStop();
                    }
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
            Accepted = state == ServiceState.Running ? AcceptStop | AcceptShutdown | AcceptSessionChange : 0,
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
