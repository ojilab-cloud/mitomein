using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;

[StructLayout(LayoutKind.Sequential)]
internal struct Plan
{
    public int FaultAt, Fault, Error, Act;
    public int OpenAsOther, ForeignImage, Lingers, ExitCode, Tag, Reset, Protect, RanBefore;
}

// Everything but the service is in memory. The service goes through the real adapter and the
// real inspection down to the synthetic SCM.
internal sealed class ScmHost : ITrialHost
{
    public const string Program = @"C:\Program Files\MitomeinHyperVTrial418dc0f1\ServiceHost.exe";
    private const string Files = "O:BAG:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
    private const string Service = "O:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    [DllImport("fake")] private static extern void fake_reset(ref Plan plan, byte[] descriptor, int size, int exists);
    [DllImport("fake")] private static extern IntPtr fake_calls();
    [DllImport("fake")] private static extern int fake_get(int what);
    [DllImport("fake")] public static extern void fake_unreadable(int on);
    [DllImport("fake")] public static extern void fake_pass(int milliseconds);
    [DllImport("fake")] public static extern void fake_opening_race(int which);
    [DllImport("fake")] public static extern void fake_change(int which);

    private bool folder;
    private double now;

    public ScmHost(Plan plan, bool exists = false)
    {
        byte[] descriptor = Descriptor(Service);
        fake_reset(ref plan, descriptor, descriptor.Length, exists ? 1 : 0);
    }

    public static bool ServiceThere { get { return fake_get(0) != 0; } }
    public static bool OtherProcessAlive { get { return fake_get(1) != 0; } }
    public static bool OwnProcessAlive { get { return fake_get(6) != 0; } }
    public static int OpenHandles { get { return fake_get(2); } }
    public static int UnexpectedUses { get { return fake_get(3); } }
    public static bool RanBriefly { get { return fake_get(5) != 0; } }
    public static int GrantedAccess { get { return fake_get(4); } }
    public static string[] Calls { get { return Marshal.PtrToStringAnsi(fake_calls()).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries); } }

    private static byte[] Descriptor(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    // The key is not the subject here: it passes at once and touches nothing.
    private sealed class PassingKey : ITrialKeyChannel
    {
        public void Accept(ITrialProcess process) { }
        public KeyTrialResult Run() { return new KeyTrialResult(KeyOutcome.Passed); }
        public void Dispose() { }
    }
    public ITrialKeyChannel OpenKeyChannel() { return new PassingKey(); }

    public TimeSpan Elapsed { get { return TimeSpan.FromSeconds(now); } }
    public void Pause(TimeSpan duration) { now += duration.TotalSeconds; fake_pass((int)duration.TotalMilliseconds); }
    public Presence FindService() { return ServiceThere ? Presence.Present : Presence.Absent; }
    public Presence FindDirectory() { return folder ? Presence.Present : Presence.Absent; }
    public Presence FindProfile() { return Presence.Absent; }
    public LogonRightFacts ReadLogonRight() { return new LogonRightFacts { Granted = new[] { "S-1-5-80-0" }, Denied = new string[0] }; }
    public byte[] ReadParentDescriptor() { return Descriptor(Files); }
    public Creation CreateDirectory(out ITrialDirectory directory) { folder = true; directory = new Folder(this); return Creation.Created; }
    public Creation CreateDisabledService(string imagePath, out ITrialService service)
    {
        return ScmTrialService.CreateDisabled(imagePath, out service);
    }

    private sealed class Folder : ITrialDirectory
    {
        private readonly ScmHost host;
        private byte[] content;
        public Folder(ScmHost host) { this.host = host; }
        public string ExecutablePath { get { return Program; } }
        public void WriteNewExecutable(byte[] bytes) { content = bytes; }
        public PlacementFacts Read()
        {
            return new PlacementFacts { Names = new[] { "ServiceHost.exe" }, Content = content,
                DirectoryDescriptor = Descriptor(Files), FileDescriptor = Descriptor(Files) };
        }
        public void Delete() { host.folder = false; }
        public void Dispose() { }
    }
}

// Offline checks only. They show how the parts fit, never how Windows behaves.
internal static class ScmChecks
{
    private static readonly byte[] Artifact = { 77, 90, 1 };
    private static readonly string Image = "\"" + ScmHost.Program + "\"";
    private const int AccessDenied = 5, CallFailed = 1726;
    // What fake_change changes.
    private const int OtherNumber = 1, ProcessEnds = 2, StopsByItself = 3, OtherType = 4, SystemProcess = 5, RefusesControl = 6;
    private static int failures, checks;
    private static double waited; // Seconds of the last flow.

    private static void Expect(string name, object expected, object actual)
    {
        checks++;
        if (Equals(expected, actual)) return;
        failures++;
        Console.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static Plan Healthy { get { return new Plan { FaultAt = -1 }; } }
    private static int Count(string call) { return Array.FindAll(ScmHost.Calls, delegate(string each) { return each == call; }).Length; }
    private static bool Throws(Action action) { try { action(); return false; } catch (InvalidOperationException) { return true; } }

    private static string Text(TrialReport report)
    {
        ItemReport service = report.Items[0], process = report.Items[2];
        return report.Stage + (report.ServicePassed ? " passed " : " failed ") + service.Residue + ":" + service.Action + " " + process.Residue;
    }

    private static TrialReport Flow(string name, string expected, Plan plan, bool exists = false)
    {
        TrialReport report;
        ScmHost host = new ScmHost(plan, exists);
        using (SHA256 sha = SHA256.Create()) report = ServiceTrial.Run(host, Artifact, sha.ComputeHash(Artifact), ScmHost.Program);
        waited = host.Elapsed.TotalSeconds;
        if (expected != null) Expect(name, expected, Text(report));
        Expect(name + ": open handles, unexpected uses", "0 0", ScmHost.OpenHandles + " " + ScmHost.UnexpectedUses);
        Expect(name + ": at most one start, stop and deletion", true, Count("Start") <= 1 && Count("Stop") <= 1 && Count("Delete") <= 1);
        Expect(name + ": residue is not hidden", false, ScmHost.ServiceThere && report.Items[0].Residue == Residue.None);
        bool running = ScmHost.OtherProcessAlive || ScmHost.OwnProcessAlive;
        Expect(name + ": a running process is not hidden", false, running && report.Items[2].Residue == Residue.None);
        foreach (ItemReport item in report.Items)
            Expect(name + ": " + item.Item + " is not to be cleaned while something runs", false, running && item.Action == ManualAction.Cleanup);
        return report;
    }

    private static void CheckFlow()
    {
        const string Kept = " failed Present:Cleanup ", InUse = " failed Present:Investigate Present";
        Flow("healthy", "Completed passed None:None None", Healthy);
        Expect("least access", 0x30037, ScmHost.GrantedAccess);
        Expect("deleted", false, ScmHost.ServiceThere);
        Flow("same name", "Preflight failed Present:Investigate None", Healthy, true);
        Expect("same name is not touched", 0, ScmHost.Calls.Length);

        Plan plan = Healthy; plan.OpenAsOther = 1;
        Flow("reused process number", "Start" + InUse, plan);
        Expect("which is left alone", 0, Count("Stop"));
        plan = Healthy; plan.ForeignImage = 1;
        Flow("another program", "Start" + InUse, plan);
        Expect("which is left alone too", 0, Count("Stop"));
        plan = Healthy; plan.Lingers = 1;
        Flow("process outlives STOPPED", "Stop" + InUse, plan);
        plan = Healthy; plan.ExitCode = 1066;
        Flow("exit code", "Stop" + Kept + "None", plan);

        plan = Healthy; plan.RanBefore = 1;
        Flow("started before", "Restrict" + Kept + "None", plan);
        plan = Healthy; plan.Tag = 1;
        Flow("tag", "Restrict" + Kept + "None", plan);
        plan = Healthy; plan.Reset = 60;
        Flow("reset period", "Restrict" + Kept + "None", plan);
        plan = Healthy; plan.Protect = 1;
        Flow("protected", "Restrict" + Kept + "None", plan);
    }

    // Each native call of a healthy run fails once, or someone else acts right before it.
    private static void CheckEveryCall()
    {
        Flow("reference", null, Healthy);
        string[] healthy = ScmHost.Calls;
        int create = Array.IndexOf(healthy, "CreateService"), start = Array.IndexOf(healthy, "Start"), image = Array.IndexOf(healthy, "Image"),
            stop = Array.IndexOf(healthy, "Stop"), delete = Array.IndexOf(healthy, "Delete");
        int lastBeforeStart = Array.LastIndexOf(healthy, "Recovery", start), lastBeforeDelete = Array.LastIndexOf(healthy, "Recovery", delete);
        for (int i = 0; i < healthy.Length; i++)
        {
            string at = " at " + i + " " + healthy[i];
            for (int fault = 1; fault <= 2; fault++)
            {
                TrialReport report = Flow("fault " + fault + at, null, new Plan { FaultAt = i, Fault = fault, Error = CallFailed });
                // Only the final look at the process follows the deletion.
                Expect("fault " + fault + at + ": completed", i > delete, report.Stage == TrialStage.Completed);
                Expect("fault " + fault + at + ": deletions", i >= delete ? 1 : 0, Count("Delete"));
                if (i < start) Expect("fault " + fault + at + ": not started", 0, Count("Start"));
                // The two queries right before the request. The flow does not ask again, but still waits for an end.
                if (i == stop - 2 || i == stop - 1)
                {
                    Expect("fault " + fault + at + ": left running without a request", "Stop failed Present:Investigate Present 0", Text(report) + " " + Count("Stop"));
                    Expect("fault " + fault + at + ": waits about 66 seconds", true, Math.Abs(waited - 66) <= 2);
                }
                if (i == create)
                    Expect("unknown creation " + fault, "Register failed " + (fault == 1 ? "None:None None" : "Present:Investigate Unknown"), Text(report));
            }

            Flow("restarted" + at, null, new Plan { FaultAt = i, Act = 1 });
            // Nothing can notice a restart after the last status query.
            if (ScmHost.OtherProcessAlive) Expect("restarted" + at + ": deletions", i == delete ? 1 : 0, Count("Delete"));

            foreach (int act in new[] { 2, 4 })
            {
                Flow("reconfigured " + act + at, null, new Plan { FaultAt = i, Act = act });
                if (i < lastBeforeStart) Expect("reconfigured " + act + at + ": not started", 0, Count("Start"));
                if (i < lastBeforeDelete) Expect("reconfigured " + act + at + ": not deleted", 0, Count("Delete"));
            }

            // Stopped again, but its last run was not ours. Right before our start nothing can notice it.
            Flow("run in between" + at, null, new Plan { FaultAt = i, Act = 5 });
            if (ScmHost.RanBriefly && i < start) Expect("run in between" + at + ": not started", 0, Count("Start"));
            if (ScmHost.RanBriefly && i != start && i < delete) Expect("run in between" + at + ": not deleted", 0, Count("Delete"));

            Flow("process replaced" + at, null, new Plan { FaultAt = i, Act = 3 });
            if (ScmHost.OtherProcessAlive)
            {
                Expect("process replaced" + at + ": not deleted", 0, Count("Delete"));
                if (i > image && i < stop) Expect("process replaced" + at + ": not stopped", 0, Count("Stop"));
            }
        }
    }

    private static string Create(string image, Plan plan, bool exists)
    {
        new ScmHost(plan, exists);
        ITrialService service = null;
        try { return ScmTrialService.CreateDisabled(image, out service) + (service == null ? "" : " service"); }
        catch (InvalidOperationException) { return "unknown"; }
        finally { if (service != null) service.Dispose(); }
    }

    private static void CheckCreation()
    {
        Expect("created", "Created service", Create(Image, Healthy, false));
        Expect("exists", "Exists", Create(Image, Healthy, true));
        Expect("manager denied", "Refused", Create(Image, new Plan { FaultAt = 0, Fault = 1, Error = AccessDenied }, false));
        foreach (KeyValuePair<int, string> each in new Dictionary<int, string> {
            { 1072, "Exists" }, { 1073, "Exists" }, { 1078, "Refused" }, { AccessDenied, "unknown" }, { 1057, "unknown" }, { CallFailed, "unknown" }, { 0, "unknown" } })
            Expect("creation error " + each.Key, each.Value, Create(Image, new Plan { FaultAt = 1, Fault = 1, Error = each.Key }, false));
        foreach (string image in new[] { null, "", ScmHost.Program, Image + " --x", "\"ServiceHost.exe\"", @"""\\server\share\ServiceHost.exe""",
            @"""%ProgramFiles%\x\ServiceHost.exe""", @"""C:\%x%\ServiceHost.exe""", @"""C:\x\Other.exe""", @"""C:\x\..\ServiceHost.exe""", "\"" + Image + "\"", Image + "\n" })
        {
            Expect("path " + image, "Refused", Create(image, Healthy, false));
            Expect("path " + image + ": no call", 0, ScmHost.Calls.Length);
        }
        Expect("handles after creations", 0, ScmHost.OpenHandles);
    }

    private static ITrialService Ready(Plan plan)
    {
        ITrialService service;
        new ScmHost(plan);
        ScmTrialService.CreateDisabled(Image, out service);
        service.SetUnrestrictedSid();
        service.SetRequiredPrivileges(TrialPolicy.RequiredPrivileges());
        return service;
    }

    // The adapter refuses on its own, whatever its caller does.
    private static void CheckRefusals()
    {
        using (ITrialService service = Ready(Healthy))
        {
            foreach (string[] each in new[] { null, new string[0], new[] { "SeDebugPrivilege" }, new[] { "SeChangeNotifyPrivilege", "SeDebugPrivilege" } })
            {
                string[] privileges = each;
                Expect("other privileges", true, Throws(delegate { service.SetRequiredPrivileges(privileges); }));
            }
            Expect("only the fixed privileges were set", 1, Count("SetPrivileges"));
            Expect("start while disabled", true, Throws(service.Start));
            service.SetDemandStart();
            Expect("delete before a start", true, Throws(service.Delete));
            Expect("stop before a start", true, Throws(service.RequestStop));
            Expect("open before a start", true, Throws(delegate { service.OpenProcess(); }));
            ScmHost.fake_unreadable(1);
            Expect("start with an unreadable configuration", true, Throws(service.Start));
            Expect("not started", 0, Count("Start"));
            ScmHost.fake_unreadable(0);
            service.Start();
            Expect("second start", true, Throws(service.Start));
            Expect("SID cannot change after startup", true, Throws(service.SetUnrestrictedSid));
            Expect("change after the start", true, Throws(service.SetDemandStart));
            using (service.OpenProcess())
            {
                ScmHost.fake_pass(1000);
                Expect("delete while running", true, Throws(service.Delete));
                // Still running after the failure, so only the first attempt can explain the refusal.
                ScmHost.fake_change(RefusesControl);
                Expect("failed stop", true, Throws(service.RequestStop));
                Expect("second stop", true, Throws(service.RequestStop));
                Expect("only one control request reached SCM", 1, Count("Stop"));
                ScmHost.fake_change(StopsByItself);
                ScmHost.fake_unreadable(1);
                Expect("delete with an unreadable configuration", true, Throws(service.Delete));
                Expect("no deletion so far", 0, Count("Delete"));
                ScmHost.fake_unreadable(0);
                service.Delete();
                Expect("deleted once everything is known", 1, Count("Delete"));
            }
        }
        Plan lingering = Healthy; lingering.Lingers = 1;
        using (ITrialService service = Ready(lingering))
        {
            service.SetDemandStart();
            service.Start();
            using (service.OpenProcess())
            {
                ScmHost.fake_pass(1000);
                service.RequestStop();
                ScmHost.fake_pass(1000);
                Expect("stopped, but its process remains", true, service.Inspect(ServiceTrialStage.Removal).Matches && Throws(service.Delete));
                Expect("not deleted while it remains", 0, Count("Delete"));
            }
        }
        foreach (int change in new[] { OtherNumber, ProcessEnds, OtherType, SystemProcess })
        using (ITrialService service = Ready(Healthy))
        {
            service.SetDemandStart();
            service.Start();
            using (ITrialProcess process = service.OpenProcess())
            {
                ScmHost.fake_pass(1000);
                ScmHost.fake_change(change);
                Expect("change " + change + " of a known process: stop refused", true, process != null && Throws(service.RequestStop));
                Expect("change " + change + " of a known process: no stop requested", 0, Count("Stop"));
            }
        }
        foreach (int race in new[] { OtherNumber, ProcessEnds })
        using (ITrialService service = Ready(Healthy))
        {
            service.SetDemandStart();
            service.Start();
            ScmHost.fake_opening_race(race);
            Expect("PID or liveness changed during open", null, service.OpenProcess());
            Expect("unverified process cannot be stopped", true, Throws(service.RequestStop));
            Expect("no stop requested", 0, Count("Stop"));
        }
        Plan other = Healthy; other.OpenAsOther = 1;
        using (ITrialService service = Ready(other))
        {
            service.SetDemandStart();
            service.Start();
            Expect("unproven process", null, service.OpenProcess());
            ScmHost.fake_pass(1000);
            Expect("no control over an unproven process", true, Throws(service.RequestStop));
            Expect("no stop requested", 0, Count("Stop"));
            ScmHost.fake_change(StopsByItself);
            Expect("stopped, but its process was never known", true, service.Inspect(ServiceTrialStage.Removal).Matches && Throws(service.Delete));
            Expect("not deleted", 0, Count("Delete"));
        }
        Expect("handles after refusals", 0, ScmHost.OpenHandles);
    }

    private static void CheckBoundary(string library)
    {
        Assembly assembly = Assembly.LoadFrom(library);
        Expect("no entry point", null, assembly.EntryPoint);
        SortedSet<string> imports = new SortedSet<string>(StringComparer.Ordinal);
        foreach (Type type in assembly.GetTypes())
            foreach (MethodInfo method in type.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(method.Name);
        Expect("native calls", "ChangeServiceConfig2W ChangeServiceConfigW CloseHandle CloseServiceHandle ControlService CreateServiceW DeleteService "
            + "OpenProcess OpenSCManagerW QueryFullProcessImageNameW QueryServiceConfig2W QueryServiceConfigW "
            + "QueryServiceObjectSecurity QueryServiceStatusEx StartServiceW WaitForSingleObject", string.Join(" ", imports));
    }

    public static int Main(string[] args)
    {
        CheckFlow();
        CheckEveryCall();
        CheckCreation();
        CheckRefusals();
        CheckBoundary(args[0]);
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed ({0})" : "{1} of {0} failed", checks, failures);
        return failures == 0 ? 0 : 1;
    }
}
