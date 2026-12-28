using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

// Reads the configuration of the created service for the policy of the flow. Both members borrow
// the handle, which can also change the service: they must only query it and never close it.
// They throw if anything is unreadable or refused, and report only what they have read.
internal interface ITrialConfigurationReader
{
    // Also refuses a service that is not stopped or has ever been started.
    ServiceFacts ReadBeforeStart(SafeHandle service, string executablePath, bool enabled);
    // The service has run by now, so its status is judged separately.
    ServiceFacts ReadForRemoval(SafeHandle service);
}

internal sealed class ScmHandle : SafeHandle
{
    private ScmHandle() : base(IntPtr.Zero, true) { }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ScmHandle OpenSCManagerW(string machine, string database, int access);

    // The manager of this computer. Invalid if refused.
    public static ScmHandle OpenManager(int access) { return OpenSCManagerW(null, null, access); }

    public override bool IsInvalid { get { return handle == IntPtr.Zero; } }
    protected override bool ReleaseHandle() { return CloseServiceHandle(handle); }
}

// The one service that this process created, reached only through the handle of that creation.
// Nothing here can open a service by name, change an ACL or a right, or end a process.
// Trial only. It has no entry point and has never run on Windows.
internal sealed class ScmTrialService : ITrialService
{
    private const int CreateAndConnect = 0x3; // SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE.
    // Query and change configuration, query status, start, stop, DELETE, READ_CONTROL.
    // Without pause, user-defined control, WRITE_DAC and WRITE_OWNER.
    private const int ServiceAccess = 0x30037;
    private const int Disabled = 4, ErrorNormal = 1, NoChange = -1, ControlStop = 1;
    private const int ServiceSidInfo = 5, RequiredPrivilegesInfo = 6; // SERVICE_CONFIG_* levels.
    private const int MarkedForDelete = 1072, ServiceExists = 1073, DuplicateDisplayName = 1078;

    // SCM expands %variables%, so a path with one does not name a fixed file.
    private static readonly Regex QuotedPath = new Regex(
        "\\A\"([A-Z]:\\\\[^\"%/]+\\\\" + Regex.Escape(TrialPolicy.FileName) + ")\"\\z", RegexOptions.CultureInvariant);

    [StructLayout(LayoutKind.Sequential)]
    private struct Status { public int Type, State, Accepted; public uint Exit, Specific; public int CheckPoint, WaitHint; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessStatus { public Status Service; public int ProcessId, Flags; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ScmHandle CreateServiceW(ScmHandle manager, string name, string displayName, int access, int type,
        int start, int errorControl, string path, string group, IntPtr tag, string dependencies, string account, string password);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool ChangeServiceConfigW(ScmHandle service, int type, int start, int errorControl, string path,
        string group, IntPtr tag, string dependencies, string account, string password, string displayName);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ChangeServiceConfig2W(ScmHandle service, int level, ref int value);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ChangeServiceConfig2W(ScmHandle service, int level, ref IntPtr text);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryServiceStatusEx(ScmHandle service, int level, out ProcessStatus status, int size, out int needed);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool StartServiceW(ScmHandle service, int count, IntPtr arguments);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ControlService(ScmHandle service, int control, out Status status);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool DeleteService(ScmHandle service);

    private readonly ScmHandle handle;
    private readonly string executablePath;
    private readonly ITrialConfigurationReader reader;
    private bool enabled, startAttempted, started, stopAttempted;
    private ScmTrialProcess process;

    private ScmTrialService(ScmHandle handle, string executablePath, ITrialConfigurationReader reader)
    {
        this.handle = handle;
        this.executablePath = executablePath;
        this.reader = reader;
    }

    /// <summary>Creates the fixed service on this computer, disabled. Never opens an existing one.</summary>
    /// <param name="imagePath">The quoted absolute path, without arguments.</param>
    /// <returns>Exists and Refused only if certainly nothing was created. Throws if that is unknown.</returns>
    public static Creation CreateDisabled(string imagePath, ITrialConfigurationReader reader, out ITrialService service)
    {
        service = null;
        Match path = QuotedPath.Match(imagePath ?? "");
        if (IntPtr.Size != 8 || reader == null || !path.Success) return Creation.Refused;
        using (ScmHandle manager = ScmHandle.OpenManager(CreateAndConnect))
        {
            if (manager.IsInvalid) return Creation.Refused;
            ScmHandle created = CreateServiceW(manager, HyperVHostSetupPolicy.ServiceName, HyperVHostSetupPolicy.ServiceName,
                ServiceAccess, HyperVHostSetupPolicy.ServiceOwnProcess, Disabled, ErrorNormal, imagePath, null, IntPtr.Zero, null,
                HyperVHostSetupPolicy.ServiceAccount, null);
            int error = Marshal.GetLastWin32Error();
            if (!created.IsInvalid)
            {
                service = new ScmTrialService(created, path.Groups[1].Value, reader);
                return Creation.Created;
            }
            if (error == ServiceExists || error == MarkedForDelete) return Creation.Exists;
            if (error == DuplicateDisplayName) return Creation.Refused;
            // Includes access denied: the manager handle had the right, so it came from a later step.
            throw new InvalidOperationException("It is unknown whether the service was created.");
        }
    }

    public void SetUnrestrictedSid()
    {
        int value = HyperVHostSetupPolicy.ServiceSidTypeUnrestricted;
        TrialPolicy.Require(!startAttempted && ChangeServiceConfig2W(handle, ServiceSidInfo, ref value));
    }

    public void SetRequiredPrivileges(string[] privileges)
    {
        // An empty list would leave every default privilege of the account.
        string list = string.Join("\0", TrialPolicy.RequiredPrivileges());
        TrialPolicy.Require(!startAttempted && list.Length > 0 && privileges != null && string.Join("\0", privileges) == list);
        IntPtr text = Marshal.StringToHGlobalUni(list + "\0"); // Marshalling adds the second zero.
        try { TrialPolicy.Require(ChangeServiceConfig2W(handle, RequiredPrivilegesInfo, ref text)); }
        finally { Marshal.FreeHGlobal(text); }
    }

    public void SetDemandStart()
    {
        TrialPolicy.Require(!startAttempted && ChangeServiceConfigW(handle, NoChange, HyperVHostSetupPolicy.ServiceDemandStart,
            NoChange, null, null, IntPtr.Zero, null, null, null, null));
        enabled = true;
    }

    public ServiceFacts ReadConfiguration()
    {
        ServiceFacts facts = startAttempted ? reader.ReadForRemoval(handle) : reader.ReadBeforeStart(handle, executablePath, enabled);
        TrialPolicy.Require(facts != null);
        return facts;
    }

    public ServiceStatusFacts ReadStatus()
    {
        ProcessStatus status;
        int needed;
        TrialPolicy.Require(QueryServiceStatusEx(handle, 0, out status, Marshal.SizeOf(typeof(ProcessStatus)), out needed)
            && status.Service.Type == HyperVHostSetupPolicy.ServiceOwnProcess && status.Flags == 0);
        return new ServiceStatusFacts {
            State = State(status.Service.State), ProcessId = status.ProcessId,
            ExitCode = status.Service.Exit, SpecificExitCode = status.Service.Specific,
        };
    }

    private static TrialServiceState State(int state)
    {
        switch (state)
        {
            case 1: return TrialServiceState.Stopped;
            case 2: return TrialServiceState.StartPending;
            case 3: return TrialServiceState.StopPending;
            case 4: return TrialServiceState.Running;
            default: return TrialServiceState.Unknown;
        }
    }

    // Reads the configuration again, so that no caller can start what was not just confirmed.
    public void Start()
    {
        TrialPolicy.Require(enabled && !startAttempted);
        TrialPolicy.RequireService(ReadConfiguration(), executablePath, true);
        startAttempted = true;
        TrialPolicy.Require(StartServiceW(handle, 0, IntPtr.Zero));
        started = true;
    }

    public ITrialProcess OpenProcess()
    {
        TrialPolicy.Require(started && process == null);
        int id = ActiveProcessId();
        if (id == 0) return null;
        ScmTrialProcess opened = ScmTrialProcess.Open(id);
        if (opened == null) return null;
        bool ours = false;
        try
        {
            // The number may have passed to another process before the open. While the handle is
            // held it cannot, so a live process with the number SCM still reports is the service's.
            ours = ActiveProcessId() == id && !opened.HasExited && opened.Runs(executablePath);
        }
        finally { if (!ours) opened.Dispose(); }
        if (ours) process = opened;
        return process;
    }

    private int ActiveProcessId()
    {
        ServiceStatusFacts status = ReadStatus();
        return status.State == TrialServiceState.StartPending || status.State == TrialServiceState.Running ? status.ProcessId : 0;
    }

    public void RequestStop()
    {
        TrialPolicy.Require(started && !stopAttempted);
        stopAttempted = true;
        Status ignored;
        TrialPolicy.Require(ControlService(handle, ControlStop, out ignored));
    }

    // Repeats the conditions of the flow, because this is the last place that can refuse.
    // SCM has no conditional deletion, so a change after these reads goes unnoticed.
    public void Delete()
    {
        TrialPolicy.Require(process != null);
        TrialPolicy.RequireService(ReadConfiguration(), executablePath, true);
        TrialPolicy.Require(process.HasExited);
        ServiceStatusFacts status = ReadStatus();
        TrialPolicy.Require(status.State == TrialServiceState.Stopped && status.ProcessId == 0);
        TrialPolicy.Require(DeleteService(handle));
    }

    public void Dispose() { handle.Dispose(); }
}

internal sealed class ScmTrialProcess : ITrialProcess
{
    private const int QueryLimitedInformationAndSynchronize = 0x101000;
    private const int WaitObject = 0, WaitTimeout = 258, MaximumPath = 32768;

    private sealed class ProcessHandle : SafeHandle
    {
        private ProcessHandle() : base(IntPtr.Zero, true) { }
        public override bool IsInvalid { get { return handle == IntPtr.Zero; } }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern ProcessHandle OpenProcess(int access, bool inherit, int id);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int WaitForSingleObject(ProcessHandle process, int milliseconds);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(ProcessHandle process, int flags, StringBuilder path, ref int size);

    private readonly ProcessHandle handle;
    private readonly int id;
    private ScmTrialProcess(ProcessHandle handle, int id) { this.handle = handle; this.id = id; }

    // Null if Windows refuses. Enabling a debug privilege instead would widen what the trial may do.
    internal static ScmTrialProcess Open(int id)
    {
        ProcessHandle opened = OpenProcess(QueryLimitedInformationAndSynchronize, false, id);
        return opened.IsInvalid ? null : new ScmTrialProcess(opened, id);
    }

    public int Id { get { return id; } }

    public bool HasExited
    {
        get
        {
            int result = WaitForSingleObject(handle, 0);
            TrialPolicy.Require(result == WaitObject || result == WaitTimeout);
            return result == WaitObject;
        }
    }

    internal bool Runs(string executablePath)
    {
        StringBuilder path = new StringBuilder(MaximumPath);
        int size = path.Capacity;
        return QueryFullProcessImageNameW(handle, 0, path, ref size)
            && string.Equals(path.ToString(), executablePath, StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose() { handle.Dispose(); }
}
