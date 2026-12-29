using System;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;

// The leading fields of plan_t in fake-scm.c. The rest stays zero.
[StructLayout(LayoutKind.Sequential, Size = 256)]
internal struct ServicePlan { public int FaultAt, Fault, Error, Act; }

// Runs the flow with all real parts on one synthetic computer. The parts have their own checks;
// these look for what only the whole can get wrong: order, lifetimes and what the report claims.
internal static class JoinChecks
{
    private const string Parent = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)";
    private const string WritableParent = "O:BAD:P(A;;FA;;;BA)(A;;0x1301bf;;;BU)";
    private const string Service = "O:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
    private const int OurFolder = 1, OurFile = 2, ForeignFile = 4, LastFileAction = 12, LastServiceAction = 5, CallFailed = 1726;
    private static readonly byte[] Artifact = { 77, 90, 1, 2, 3 };
    private static readonly ServicePlan Healthy = new ServicePlan { FaultAt = -1 };
    private static int failures, runs;

    [DllImport("fake")] private static extern void join_reset(byte[] parent, int parentSize, string folder, ref ServicePlan plan,
        byte[] service, int serviceSize, int serviceExists, string sid);
    [DllImport("fake")] private static extern void join_fail_query(int at);
    [DllImport("fake")] private static extern void join_plan_files(int fault, int at, int action);
    [DllImport("fake")] private static extern int join_queries();
    [DllImport("fake")] private static extern int join_file_calls();
    [DllImport("fake")] private static extern int join_open_handles();
    [DllImport("fake")] private static extern int join_violations();
    [DllImport("fake")] private static extern int fake_left();
    [DllImport("fake")] private static extern int fake_get(int what);
    [DllImport("fake")] private static extern IntPtr fake_calls();
    [DllImport("fake")] private static extern void fake_add_existing(int kind);
    [DllImport("fake")] private static extern void fake_right(int deny, int status, string sids, int count);

    private static void Expect(string name, object expected, object actual)
    {
        if (Equals(expected, actual)) return;
        failures++;
        Console.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static byte[] Bytes(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void Reset(ServicePlan plan, string parent = Parent, string folder = "plain", bool exists = false)
    {
        byte[] directory = Bytes(parent), service = Bytes(Service);
        join_reset(directory, directory.Length, folder, ref plan, service, service.Length, exists ? 1 : 0, HostPreflight.ServiceSid);
    }

    private static string[] ServiceCalls { get { return Marshal.PtrToStringAnsi(fake_calls()).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries); } }

    private static string Text(TrialReport report)
    {
        string text = report.Stage + (report.ServicePassed ? " passed" : " failed") + (report.ChangeAttempted ? "" : " unchanged");
        foreach (ItemReport item in report.Items) text += " " + item.Residue + ":" + item.Action;
        return text;
    }

    // What has to hold however a run ends.
    private static TrialReport Run(string name, string expected = null)
    {
        TrialReport report;
        runs++;
        using (SHA256 sha = SHA256.Create()) report = TrialHost.Run(Artifact, sha.ComputeHash(Artifact),
            @"C:\Program Files\MitomeinHyperVServiceTrial\ServiceHost.exe");
        if (expected != null) Expect(name, expected, Text(report));
        bool service = fake_get(0) != 0, folder = (fake_left() & (OurFolder | OurFile)) != 0;
        Expect(name + ": open handles", 0, join_open_handles());
        Expect(name + ": violations", 0, join_violations());
        Expect(name + ": service residue is reported", false, service && report.Items[0].Residue == Residue.None);
        Expect(name + ": directory residue is reported", false, folder && report.Items[1].Residue == Residue.None);
        bool running = fake_get(1) != 0 || fake_get(6) != 0;
        Expect(name + ": a running process is reported", false, running && report.Items[2].Residue == Residue.None);
        foreach (ItemReport item in report.Items)
            Expect(name + ": " + item.Item + " is not to be cleaned while something runs", false, running && item.Action == ManualAction.Cleanup);
        Expect(name + ": files of others are not to be cleaned", false,
            fake_left() > 0 && (fake_left() & ForeignFile) != 0 && report.Items[1].Action == ManualAction.Cleanup);
        Expect(name + ": completed means removed", false, report.Stage == TrialStage.Completed && (service || folder));
        Expect(name + ": the files outlive the service", false, service && Array.IndexOf(ServiceCalls, "CreateService") >= 0 && !folder);
        if (!report.ChangeAttempted) Expect(name + ": nothing was made", false, folder || Array.IndexOf(ServiceCalls, "CreateService") >= 0);
        return report;
    }

    private static void CheckOutcomes()
    {
        const string Untouched = "Preflight failed unchanged ";
        Reset(Healthy);
        // Windows keeps the profile, and nothing here may delete it.
        Run("healthy", "Completed passed None:None None:None None:None Present:Cleanup None:None");

        Reset(Healthy, exists: true);
        Run("same service", Untouched + "Present:Investigate None:None None:None None:None None:None");
        for (int kind = 0; kind <= 2; kind++)
        {
            Reset(Healthy);
            fake_add_existing(kind);
            Run("same directory " + kind, Untouched + "None:None Present:Investigate None:None None:None None:None");
        }
        Reset(Healthy, WritableParent);
        Run("parent that users can change", Untouched + "None:None None:None None:None None:None None:None");
        // The parent cannot be opened at all, and there still is a report.
        Reset(Healthy, folder: "junction");
        Run("parent behind a link", Untouched + "None:None Unknown:Investigate None:None None:None None:None");
        Reset(Healthy);
        fake_right(1, 0, "S-1-5-32-545", -1);
        Run("denied right", Untouched + "None:None None:None None:None None:None None:None");
    }

    // Each call of a healthy run fails once, or someone else acts right before it.
    private static void CheckEveryCall()
    {
        Reset(Healthy);
        Run("reference");
        int files = join_file_calls(), queries = join_queries();
        string[] service = ServiceCalls;
        int delete = Array.IndexOf(service, "Delete");
        Expect("the reference is complete", true, files > 0 && queries > 0 && delete > 0);

        for (int at = 0; at < queries; at++)
        {
            Reset(Healthy);
            join_fail_query(at);
            Run("query " + at);
        }
        for (int at = 0; at < files; at++)
        {
            for (int action = 0; action <= LastFileAction; action++)
            {
                Reset(Healthy);
                join_plan_files(action == 0 ? at : -1, action == 0 ? -1 : at, action);
                Run("files " + at + (action == 0 ? " fails" : " after action " + action));
            }
        }
        for (int at = 0; at < service.Length; at++)
        {
            for (int fault = 1; fault <= 2; fault++)
            {
                string name = "service " + at + " " + service[at] + " fault " + fault;
                Reset(new ServicePlan { FaultAt = at, Fault = fault, Error = CallFailed });
                Run(name);
                if (at <= delete) Expect(name + ": the file stays", OurFolder, fake_left() & OurFolder
                    | (Array.IndexOf(ServiceCalls, "CreateService") < 0 ? OurFolder : 0));
            }
            for (int action = 1; action <= LastServiceAction; action++)
            {
                Reset(new ServicePlan { FaultAt = at, Act = action });
                Run("service " + at + " " + service[at] + " after action " + action);
            }
        }
    }

    public static int Main(string[] args)
    {
        Expect("no entry point", null, Assembly.LoadFrom(args[0]).EntryPoint);
        CheckOutcomes();
        CheckEveryCall();
        Console.WriteLine(failures == 0 ? "join-checks-passed ({0} runs)" : "{1} failures in {0} runs", runs, failures);
        return failures == 0 ? 0 : 1;
    }
}
