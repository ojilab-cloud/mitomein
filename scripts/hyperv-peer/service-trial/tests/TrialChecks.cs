using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Cryptography;

// Runs the flow against the in-memory host only. No Windows API is called or imitated at the
// native level, so nothing here shows that an adapter could provide these facts.
internal static class TrialChecks
{
    private static readonly byte[] Artifact = { 77, 90, 1, 2, 3 };
    private static readonly string[] Changing = {
        "CreateDirectory", "WriteFile", "CreateService", "SetSid", "SetPrivileges", "SetDemandStart",
        "Start", "RequestStop", "DeleteService", "DeleteDirectory",
    };
    private const string Approved = @"C:\Program Files\MitomeinHyperVServiceTrial\ServiceHost.exe";
    private static int failures, checks;

    private static void Expect(string name, object expected, object actual)
    {
        checks++;
        if (Equals(expected, actual)) return;
        failures++;
        Console.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static byte[] Hash(byte[] content) { using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(content); }

    private static TrialReport Run(FakeHost host) { return ServiceTrial.Run(host, Artifact, Hash(Artifact), Approved); }

    private static ItemReport Item(TrialReport report, TrialItem item)
    {
        foreach (ItemReport entry in report.Items) if (entry.Item == item) return entry;
        throw new InvalidOperationException();
    }

    private static string Text(TrialReport report)
    {
        List<string> parts = new List<string> { report.Stage.ToString(), report.ServicePassed ? "passed" : "not-passed" };
        foreach (ItemReport item in report.Items)
            if (item.Residue != Residue.None || item.Action != ManualAction.None)
                parts.Add(item.Item + ":" + item.Residue + ":" + item.Action);
        return string.Join(" ", parts);
    }

    // Holds for every run, whatever failed or interfered.
    private static void CheckInvariants(string name, FakeHost host, TrialReport report)
    {
        Expect(name + ": at most one start, stop and removal", true, host.Count("Start") <= 1 && host.Count("RequestStop") <= 1
            && host.Count("DeleteService") <= 1 && host.Count("DeleteDirectory") <= 1);
        Expect(name + ": removal only after the service passed", true, report.ServicePassed || host.Count("DeleteService") + host.Count("DeleteDirectory") == 0);
        Expect(name + ": files go only after the service", true, host.Count("DeleteDirectory") == 0 || (host.Count("DeleteService") == 1 && !host.ServiceThere) || host.ServiceForeign);
        if (!report.ChangeAttempted)
            Expect(name + ": no change was attempted", false, host.Calls.Exists(delegate(string call) { return Array.IndexOf(Changing, call) >= 0; }));

        bool[] there = { host.ServiceThere, host.FolderThere, host.OwnProcessAlive, host.ProfileThere, false };
        bool[] foreign = { host.ServiceForeign, host.FolderForeign, false, false, false };
        bool manual = false;
        for (int i = 0; i < there.Length; i++)
        {
            ItemReport item = Item(report, (TrialItem)i);
            Expect(name + ": " + item.Item + " is not hidden", false, there[i] && item.Residue == Residue.None);
            Expect(name + ": " + item.Item + " is not invented", false, !there[i] && item.Residue == Residue.Present && item.Item != TrialItem.LogonRight);
            Expect(name + ": " + item.Item + " action", true, item.Residue == Residue.None ? item.Action == ManualAction.None
                : item.Residue == Residue.Unknown ? item.Action == ManualAction.Investigate : item.Action != ManualAction.None);
            Expect(name + ": " + item.Item + " of someone else is not ours to clean", false, foreign[i] && item.Action == ManualAction.Cleanup);
            manual |= item.Action != ManualAction.None;
        }
        Expect(name + ": manual action", manual, report.ManualActionRequired);
    }

    private static TrialReport Check(string name, string expected, Action<FakeHost> arrange)
    {
        FakeHost host = new FakeHost();
        arrange(host);
        TrialReport report = Run(host);
        Expect(name, expected, Text(report));
        CheckInvariants(name, host, report);
        Expect(name + ": handles", 0, host.OpenHandles);
        return report;
    }

    private static void CheckHealthy()
    {
        FakeHost host = new FakeHost();
        TrialReport report = Run(host);
        Expect("healthy run leaves only the profile", "Completed passed Profile:Present:Cleanup", Text(report));
        CheckInvariants("healthy", host, report);
        List<string> changes = host.Calls.FindAll(delegate(string call) { return Array.IndexOf(Changing, call) >= 0; });
        Expect("order of changes", "CreateDirectory WriteFile CreateService SetSid SetPrivileges SetDemandStart Start RequestStop DeleteService DeleteDirectory",
            string.Join(" ", changes));
        Expect("restrictions are read back before enabling", "InspectDisabled", host.Calls[host.Calls.IndexOf("SetDemandStart") - 1]);
        Expect("and again right before starting", "InspectDemandStart", host.Calls[host.Calls.IndexOf("Start") - 1]);
        Expect("and right before deleting", "InspectRemoval", host.Calls[host.Calls.IndexOf("DeleteService") - 1]);
        Expect("exit code", "0 0", report.ExitCode + " " + report.SpecificExitCode);
        Check("no profile, nothing left", "Completed passed", delegate(FakeHost h) { h.MakesProfile = false; });
    }

    private static void CheckPreflight()
    {
        FakeHost untouched = new FakeHost();
        Expect("wrong artifact", "Artifact not-passed", Text(ServiceTrial.Run(untouched, Artifact, Hash(new byte[1]), Approved)));
        Expect("wrong artifact is not placed", false, untouched.Calls.Contains("CreateDirectory"));

        const string Elsewhere = @"D:\Program Files\MitomeinHyperVServiceTrial\ServiceHost.exe";
        foreach (string path in new[] { null, "\"" + Approved + "\"", Approved.ToLowerInvariant(), Elsewhere })
        {
            // The host agrees with the approval, so only the fixed policy can refuse.
            FakeHost agreeing = new FakeHost { ProgramPath = path };
            Expect("approved path " + path, "Artifact not-passed", Text(ServiceTrial.Run(agreeing, Artifact, Hash(Artifact), path)));
            Expect("approved path " + path + ": no change", 0, agreeing.Calls.FindAll(delegate(string call) { return Array.IndexOf(Changing, call) >= 0; }).Count);
        }
        FakeHost other = new FakeHost { ProgramPath = Elsewhere };
        Expect("placed elsewhere", "Place not-passed Directory:Present:Cleanup", Text(Run(other)));
        Expect("placed elsewhere: nothing is written", 0, other.Count("WriteFile"));
        FakeHost moved = new FakeHost { FaultAt = HealthyCalls().IndexOf("SetDemandStart"), Interfere = delegate(FakeHost h) { h.ProgramPath = Elsewhere; } };
        Expect("elsewhere before the start", "Enable not-passed Service:Present:Cleanup Directory:Present:Cleanup", Text(Run(moved)));

        Check("service exists", "Preflight not-passed Service:Present:Investigate",
            delegate(FakeHost h) { h.ServiceThere = h.ServiceForeign = true; });
        Check("directory exists", "Preflight not-passed Directory:Present:Investigate",
            delegate(FakeHost h) { h.FolderThere = h.FolderForeign = true; });
        Check("profile exists", "Preflight not-passed Profile:Present:Investigate", delegate(FakeHost h) { h.ProfileThere = true; });
        Check("service unknown", "Preflight not-passed Service:Unknown:Investigate", delegate(FakeHost h) { h.ServiceAnswer = Presence.Unknown; });
        Check("directory unknown", "Preflight not-passed Directory:Unknown:Investigate", delegate(FakeHost h) { h.FolderAnswer = Presence.Unknown; });
        Check("profile unknown", "Preflight not-passed Profile:Unknown:Investigate", delegate(FakeHost h) { h.ProfileAnswer = Presence.Unknown; });

        Action<FakeHost>[] refusals = {
            delegate(FakeHost h) { h.Right.Granted = new[] { "S-1-5-20" }; },
            delegate(FakeHost h) { h.Right.Denied = new[] { "S-1-5-21-1-2-3-1001" }; },
            delegate(FakeHost h) { h.ParentSddl = "O:BAG:BAD:(A;;FA;;;BA)(A;;0x1301bf;;;BU)"; },       // Users modify
            delegate(FakeHost h) { h.ParentSddl = "O:BAG:BAD:(A;;FA;;;BA)(A;OICIIO;GW;;;BU)"; },       // inherited write
            delegate(FakeHost h) { h.ParentSddl = "O:BAG:BAD:(A;;FA;;;BA)(A;;FA;;;CO)"; },             // effective, not inherit-only
            delegate(FakeHost h) { h.ParentSddl = "O:BUG:BAD:(A;;FA;;;BA)"; },                         // owner can rewrite the DACL
            delegate(FakeHost h) { h.ParentSddl = "O:BAG:BAD:(D;;FA;;;BU)(A;;FA;;;BA)"; },             // deny entries are not evaluated
            delegate(FakeHost h) { h.ParentSddl = "O:BAG:BA"; },                                       // no DACL
        };
        for (int i = 0; i < refusals.Length; i++) Check("preflight refusal " + i, "Preflight not-passed", refusals[i]);
    }

    private static void CheckReadBack()
    {
        Action<PlacementFacts>[] placements = {
            delegate(PlacementFacts f) { f.Content[0] ^= 1; }, delegate(PlacementFacts f) { f.HasLink = true; },
            delegate(PlacementFacts f) { f.Names = new[] { "ServiceHost.exe", "ServiceHost.exe.config" }; },
            delegate(PlacementFacts f) { f.DirectoryDescriptor = FakeHost.Descriptor("O:BAG:BAD:(A;;FA;;;BU)"); },
            delegate(PlacementFacts f) { f.FileDescriptor = FakeHost.Descriptor("O:BAG:BAD:(A;;FA;;;BU)"); },
            delegate(PlacementFacts f) { f.FileDescriptor = null; },
        };
        for (int i = 0; i < placements.Length; i++)
        {
            Action<PlacementFacts> alter = placements[i];
            Check("placement " + i, "Place not-passed Directory:Present:Cleanup", delegate(FakeHost h) { h.AlterPlacement = alter; });
        }
        const string Left = " Service:Present:Cleanup Directory:Present:Cleanup";
        foreach (KeyValuePair<ServiceTrialStage, string> each in new Dictionary<ServiceTrialStage, string> {
            { ServiceTrialStage.Disabled, "Restrict not-passed" + Left }, { ServiceTrialStage.DemandStart, "Enable not-passed" + Left },
            { ServiceTrialStage.Removal, "Recheck passed" + Left + " Profile:Present:Cleanup" } })
            foreach (ServiceTrialVerdict verdict in new[] { null, new ServiceTrialVerdict(ServiceTrialItem.Access, false), new ServiceTrialVerdict(ServiceTrialItem.Status, true) })
            {
                ServiceTrialStage refused = each.Key;
                ServiceTrialVerdict answer = verdict;
                Check(refused + " verdict " + (answer == null ? "missing" : answer.Refused.ToString()), each.Value,
                    delegate(FakeHost h) { h.AlterVerdict = delegate(ServiceTrialStage stage, ServiceTrialVerdict real) { return stage == refused ? answer : real; }; });
            }
    }

    private static void CheckService()
    {
        const string Left = " not-passed Service:Present:Cleanup Directory:Present:Cleanup";
        const string Profile = " Profile:Present:Cleanup";
        TrialReport refused = Check("service refuses its token", "Observe" + Left + Profile,
            delegate(FakeHost h) { h.ExitsAfter = 1; h.ExitCode = 1066; h.SpecificExitCode = 0xE0980004; });
        Expect("its code is reported", "1066 " + 0xE0980004, refused.ExitCode + " " + refused.SpecificExitCode);
        Check("late provider failure", "Observe" + Left + Profile,
            delegate(FakeHost h) { h.ExitsAfter = 30; h.ExitCode = 1066; h.SpecificExitCode = 0xE0980013; });
        Check("never running", "Start" + Left + " Process:Present:Investigate" + Profile, delegate(FakeHost h) { h.HangsInStart = true; });
        TrialReport hung = Check("does not stop", "Stop" + Left + " Process:Present:Investigate" + Profile, delegate(FakeHost h) { h.IgnoresStop = true; });
        Expect("no exit code without STOPPED", null, hung.ExitCode);
        Check("stops with an error", "Stop" + Left + Profile, delegate(FakeHost h) { h.StopExitCode = 1066; });
        Check("STOPPED but its process remains", "Stop" + Left + " Process:Present:Investigate" + Profile, delegate(FakeHost h) { h.ProcessLingers = true; });
        Check("deletion stays pending", "RemoveService passed Service:Present:Investigate Directory:Present:Cleanup" + Profile,
            delegate(FakeHost h) { h.StaysMarked = true; });
    }

    private static List<string> HealthyCalls()
    {
        FakeHost host = new FakeHost();
        Run(host);
        return host.Calls;
    }

    // Every call of a healthy run fails once, before and after it took effect.
    private static void CheckEveryFailure()
    {
        List<string> healthy = HealthyCalls();
        int closed = healthy.IndexOf("FakeDirectory.Dispose");
        foreach (Fault kind in new[] { Fault.ThrowBefore, Fault.ThrowAfter })
            for (int i = 0; i < healthy.Count; i++)
            {
                FakeHost host = new FakeHost { FaultAt = i, FaultKind = kind };
                TrialReport report = Run(host);
                string name = kind + " at " + i + " " + healthy[i];
                CheckInvariants(name, host, report);
                // The last check of the removal is the first call after the directory is closed.
                Expect(name + ": the flow ends there", i > closed + 1, report.Stage == TrialStage.Completed);
                Expect(name + ": nothing is removed afterwards", false,
                    host.Calls.FindIndex(i + 1, delegate(string call) { return call.StartsWith("Delete", StringComparison.Ordinal); }) >= 0);
                if (host.OwnProcessAlive) Expect(name + ": only an unconfirmed start or stop leaves it running", true,
                    healthy[i] == "RequestStop" || healthy[i] == "Start" || healthy[i] == "OpenProcess");
            }
    }

    // Someone else acts once, right before each call.
    private static void CheckEveryInterference()
    {
        List<string> healthy = HealthyCalls();
        int start = healthy.IndexOf("Start"), stop = healthy.IndexOf("RequestStop"), delete = healthy.IndexOf("DeleteService");
        for (int i = 0; i < healthy.Count; i++)
        {
            string at = " at " + i + " " + healthy[i];
            FakeHost host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) { h.Reconfigure(); } };
            TrialReport report = Run(host);
            CheckInvariants("reconfigured" + at, host, report);
            if (i > healthy.IndexOf("CreateService") && i < delete)
                Expect("reconfigured" + at + ": not deleted", 0, host.Count("DeleteService"));

            host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) { h.ExtraFile = h.FolderThere; } };
            report = Run(host);
            CheckInvariants("file added" + at, host, report);
            Expect("file added" + at + ": kept", true, !host.ExtraFile || host.FolderThere);

            host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) { h.Restart(); } };
            report = Run(host);
            CheckInvariants("restarted" + at, host, report);
            if (host.OtherProcessAlive)
            {
                if (i < delete) Expect("restarted" + at + ": not deleted", 0, host.Count("DeleteService"));
                Expect("restarted" + at + ": its files stay", 0, host.Count("DeleteDirectory"));
                Expect("restarted" + at + ": not stopped", i <= start ? 0 : 1, host.Count("RequestStop"));
            }

            host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) { h.Replace(); } };
            report = Run(host);
            CheckInvariants("replaced" + at, host, report);
            if (host.OtherProcessAlive && i < stop)
                Expect("replaced" + at + ": left running and in place", "0 0", host.Count("RequestStop") + " " + host.Count("DeleteService"));

            host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) {
                // Whatever happens after the last look at a name cannot be reported.
                if (!h.ServiceThere && h.FaultAt <= healthy.LastIndexOf("FindService")) h.ServiceThere = h.ServiceForeign = true;
                if (!h.FolderThere && h.FaultAt <= healthy.LastIndexOf("FindDirectory")) h.FolderThere = h.FolderForeign = true; } };
            report = Run(host);
            CheckInvariants("name taken" + at, host, report);
            Expect("name taken" + at + ": kept", true, host.ServiceThere || !host.ServiceForeign);

            host = new FakeHost { FaultAt = i, Interfere = delegate(FakeHost h) { h.Right.Granted = new[] { "S-1-5-80-0", "S-1-5-80-9" }; } };
            report = Run(host);
            bool seen = i > healthy.IndexOf("ReadLogonRight");
            Expect("logon right changed" + at, seen ? "Present Investigate" : "None None",
                Item(report, TrialItem.LogonRight).Residue + " " + Item(report, TrialItem.LogonRight).Action);
        }
    }

    // The library built without the checks must not be able to touch a host.
    private static void CheckBoundary(string library)
    {
        Assembly assembly = Assembly.LoadFrom(library);
        Expect("no entry point", null, assembly.EntryPoint);
        const BindingFlags All = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        foreach (Type type in assembly.GetTypes())
        {
            if (!type.IsInterface)
                foreach (Type implemented in type.GetInterfaces())
                    Expect(type.Name + " is no adapter", false, implemented.Name.StartsWith("ITrial", StringComparison.Ordinal));
            foreach (MethodInfo method in type.GetMethods(All))
                Expect(type.Name + "." + method.Name + " is managed", false, (method.Attributes & MethodAttributes.PinvokeImpl) != 0);
        }
        foreach (AssemblyName reference in assembly.GetReferencedAssemblies())
            Expect("reference " + reference.Name, true, reference.Name == "mscorlib" || reference.Name == "System" || reference.Name == "System.Core");
    }

    public static int Main(string[] args)
    {
        CheckHealthy();
        CheckPreflight();
        CheckReadBack();
        CheckService();
        CheckEveryFailure();
        CheckEveryInterference();
        CheckBoundary(args[0]);
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed ({0})" : "{1} of {0} failed", checks, failures);
        return failures == 0 ? 0 : 1;
    }
}
