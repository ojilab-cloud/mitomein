using System;
using System.Collections.Generic;
using System.Security.AccessControl;

internal enum Fault { None, ThrowBefore, ThrowAfter }

// An in-memory host. It keeps what is really there apart from what it tells the flow, so that
// the checks can compare the report with the truth. It is no evidence of Windows behaviour.
internal sealed class FakeHost : ITrialHost
{
    public const string Folder = @"C:\Program Files\MitomeinHyperVServiceTrial";
    private const string AdminFull = "O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)";
    public const string FileSddl = AdminFull + "(A;;0x1200a9;;;BU)(A;;0x1200a9;;;S-1-15-2-1)";
    public const string FolderSddl = AdminFull + "(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)(A;OICIIO;GXGR;;;BU)";
    public const string ServiceSddl =
        "O:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    // The truth. A foreign object has the fixed name but was not made by this run.
    public bool ServiceThere, ServiceForeign, FolderThere, FolderForeign, ProfileThere, ExtraFile;
    public bool OwnProcessAlive, OtherProcessAlive, Marked;
    public int OpenHandles;

    // What a check may change before the run.
    public LogonRightFacts Right = new LogonRightFacts { Granted = new[] { "S-1-5-80-0", "S-1-5-20" }, Denied = new string[0] };
    public string ParentSddl = FolderSddl;
    public Presence? ServiceAnswer, FolderAnswer, ProfileAnswer;
    public Action<PlacementFacts> AlterPlacement = delegate { };
    public Action<ServiceFacts> AlterService = delegate { };
    public bool MakesProfile = true, IgnoresStop, ProcessLingers, StaysMarked, HangsInStart;
    public double ExitsAfter = double.MaxValue;
    public uint ExitCode, SpecificExitCode, StopExitCode;

    // Every call that the flow makes, and one fault or outside action at a chosen call.
    public readonly List<string> Calls = new List<string>();
    public int FaultAt = -1;
    public Fault FaultKind;
    public Action<FakeHost> Interfere;

    private double now, changedAt;
    private byte[] file;
    private ServiceFacts facts;
    private TrialServiceState state = TrialServiceState.Stopped;
    private uint win32, specific;

    public int Count(string name) { return Calls.FindAll(delegate(string call) { return call == name; }).Count; }

    private T Call<T>(string name, Func<T> effect)
    {
        bool hit = Calls.Count == FaultAt;
        Calls.Add(name);
        if (hit && Interfere != null) Interfere(this);
        if (hit && FaultKind == Fault.ThrowBefore) throw new TimeoutException();
        T result = effect();
        if (hit && FaultKind == Fault.ThrowAfter) throw new TimeoutException();
        return result;
    }

    private void Call(string name, Action effect) { Call(name, delegate { effect(); return true; }); }

    private static void Need(bool condition) { if (!condition) throw new InvalidOperationException(); }

    public static byte[] Descriptor(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    public TimeSpan Elapsed { get { return TimeSpan.FromSeconds(now); } }

    public void Pause(TimeSpan duration)
    {
        now += duration.TotalSeconds;
        if (now > 1000) throw new InvalidProgramException("The flow does not end.");
        double since = now - changedAt;
        if (state == TrialServiceState.StartPending && !HangsInStart && since >= 1) Enter(TrialServiceState.Running);
        else if (state == TrialServiceState.StopPending && !IgnoresStop && since >= 1) End(StopExitCode, 0);
        else if (state == TrialServiceState.Running && OwnProcessAlive && since >= ExitsAfter) End(ExitCode, SpecificExitCode);
        else if (state == TrialServiceState.Stopped && since >= 1 && !ProcessLingers) OwnProcessAlive = false;
    }

    private void Enter(TrialServiceState next) { state = next; changedAt = now; }
    private void End(uint code, uint detail) { win32 = code; specific = detail; Enter(TrialServiceState.Stopped); }

    // Outside actions.
    public void Restart()
    {
        if (!ServiceThere || Marked || state != TrialServiceState.Stopped || facts.StartType != 3) return;
        OtherProcessAlive = true;
        Enter(TrialServiceState.Running);
    }
    // Our process ends and another start follows between two observations.
    public void Replace()
    {
        if (state != TrialServiceState.Running || !OwnProcessAlive) return;
        OwnProcessAlive = false;
        OtherProcessAlive = true;
    }
    public void Reconfigure() { if (facts != null) facts.RecoveryActions = 1; }

    public Presence FindService()
    {
        return Call("FindService", delegate { return ServiceAnswer ?? (ServiceThere ? Presence.Present : Presence.Absent); });
    }
    public Presence FindDirectory()
    {
        return Call("FindDirectory", delegate { return FolderAnswer ?? (FolderThere ? Presence.Present : Presence.Absent); });
    }
    public Presence FindProfile()
    {
        return Call("FindProfile", delegate { return ProfileAnswer ?? (ProfileThere ? Presence.Present : Presence.Absent); });
    }
    public LogonRightFacts ReadLogonRight()
    {
        return Call("ReadLogonRight", delegate {
            return new LogonRightFacts { Granted = (string[])Right.Granted.Clone(), Denied = (string[])Right.Denied.Clone() }; });
    }
    public byte[] ReadParentDescriptor() { return Call("ReadParentDescriptor", delegate { return Descriptor(ParentSddl); }); }

    public Creation CreateDirectory(out ITrialDirectory directory)
    {
        ITrialDirectory made = null;
        try
        {
            return Call("CreateDirectory", delegate
            {
                if (FolderThere) return Creation.Exists;
                FolderThere = true;
                made = new FakeDirectory(this);
                return Creation.Created;
            });
        }
        finally { directory = made; }
    }

    public Creation CreateDisabledService(string imagePath, out ITrialService service)
    {
        ITrialService made = null;
        try
        {
            return Call("CreateService", delegate
            {
                if (ServiceThere) return Creation.Exists;
                ServiceThere = true;
                facts = new ServiceFacts {
                    Name = "MitomeinHyperVHostEvidence", DisplayName = "MitomeinHyperVHostEvidence",
                    Account = @"NT Service\MitomeinHyperVHostEvidence", ImagePath = imagePath, Type = 0x10,
                    StartType = 4, ErrorControl = 1, Dependencies = new string[0], RequiredPrivileges = new string[0],
                    Descriptor = Descriptor(ServiceSddl),
                };
                made = new FakeService(this);
                return Creation.Created;
            });
        }
        finally { service = made; }
    }

    private abstract class Handle : IDisposable
    {
        protected readonly FakeHost Host;
        private bool closed;
        protected Handle(FakeHost host) { Host = host; host.OpenHandles++; }
        protected virtual void Closed() { }
        public void Dispose()
        {
            if (closed) return;
            Host.Call(GetType().Name + ".Dispose", delegate { closed = true; Host.OpenHandles--; Closed(); });
        }
    }

    private sealed class FakeDirectory : Handle, ITrialDirectory
    {
        public FakeDirectory(FakeHost host) : base(host) { }
        public string ExecutablePath { get { return Folder + @"\ServiceHost.exe"; } }
        public void WriteNewExecutable(byte[] content)
        {
            Host.Call("WriteFile", delegate { Need(Host.file == null); Host.file = content; });
        }
        public PlacementFacts Read()
        {
            return Host.Call("ReadDirectory", delegate
            {
                PlacementFacts placement = new PlacementFacts {
                    Names = Host.ExtraFile ? new[] { "ServiceHost.exe", "version.dll" } : new[] { "ServiceHost.exe" },
                    Content = (byte[])Host.file.Clone(),
                    DirectoryDescriptor = Descriptor(FolderSddl), FileDescriptor = Descriptor(FileSddl),
                };
                Host.AlterPlacement(placement);
                return placement;
            });
        }
        public void Delete()
        {
            Host.Call("DeleteDirectory", delegate
            {
                Need(!Host.OwnProcessAlive && !Host.OtherProcessAlive);
                Host.file = null;
                Need(!Host.ExtraFile);
                Host.FolderThere = false;
            });
        }
    }

    private sealed class FakeService : Handle, ITrialService
    {
        public FakeService(FakeHost host) : base(host) { }
        public void SetUnrestrictedSid() { Host.Call("SetSid", delegate { Host.facts.SidType = 1; }); }
        public void SetRequiredPrivileges(string[] privileges) { Host.Call("SetPrivileges", delegate { Host.facts.RequiredPrivileges = privileges; }); }
        public void SetDemandStart() { Host.Call("SetDemandStart", delegate { Host.facts.StartType = 3; }); }
        public ServiceFacts ReadConfiguration()
        {
            return Host.Call("ReadConfiguration", delegate
            {
                ServiceFacts f = Host.facts;
                ServiceFacts copy = new ServiceFacts {
                    Name = f.Name, DisplayName = f.DisplayName, Account = f.Account, ImagePath = f.ImagePath, Type = f.Type,
                    StartType = f.StartType, ErrorControl = f.ErrorControl, SidType = f.SidType, RecoveryActions = f.RecoveryActions,
                    Dependencies = f.Dependencies, RequiredPrivileges = f.RequiredPrivileges, Descriptor = f.Descriptor,
                };
                Host.AlterService(copy);
                return copy;
            });
        }
        public ServiceStatusFacts ReadStatus()
        {
            return Host.Call("ReadStatus", delegate
            {
                bool stopped = Host.state == TrialServiceState.Stopped;
                return new ServiceStatusFacts { State = Host.state, ProcessId = stopped ? 0 : Host.OtherProcessAlive ? 200 : 100,
                    ExitCode = stopped ? Host.win32 : 0, SpecificExitCode = stopped ? Host.specific : 0 };
            });
        }
        public void Start()
        {
            Host.Call("Start", delegate
            {
                Need(Host.state == TrialServiceState.Stopped && Host.facts.StartType == 3 && !Host.Marked);
                Host.OwnProcessAlive = true;
                Host.ProfileThere |= Host.MakesProfile;
                Host.Enter(TrialServiceState.StartPending);
            });
        }
        public ITrialProcess OpenProcess()
        {
            return Host.Call("OpenProcess", delegate { return Host.OwnProcessAlive ? new FakeProcess(Host) : null; });
        }
        public void RequestStop()
        {
            Host.Call("RequestStop", delegate
            {
                Need(Host.state == TrialServiceState.Running);
                Host.Enter(TrialServiceState.StopPending);
            });
        }
        public void Delete() { Host.Call("DeleteService", delegate { Host.Marked = true; }); }
        protected override void Closed()
        {
            if (Host.Marked && !Host.StaysMarked && Host.state == TrialServiceState.Stopped) Host.ServiceThere = false;
        }
    }

    private sealed class FakeProcess : Handle, ITrialProcess
    {
        public FakeProcess(FakeHost host) : base(host) { }
        public int Id { get { return 100; } }
        public bool HasExited { get { return Host.Call("HasExited", delegate { return !Host.OwnProcessAlive; }); } }
    }
}
