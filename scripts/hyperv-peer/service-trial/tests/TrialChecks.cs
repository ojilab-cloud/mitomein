using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

// Runs the flow against the in-memory host only. No Windows API is called or imitated at the
// native level, so nothing here shows that an adapter could provide these facts.
internal static class TrialChecks
{
    private static readonly byte[] Artifact = { 77, 90, 1, 2, 3 };
    private static readonly string[] Changing = {
        "CreateDirectory", "WriteFile", "CreateService", "SetSid", "SetPrivileges", "SetDemandStart",
        "Start", "RequestStop", "DeleteService", "DeleteDirectory",
    };
    private const string Approved = @"C:\Program Files\MitomeinHyperVTrial418dc0f1\ServiceHost.exe";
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

        Expect(name + ": waits end", false, host.Overrun);

        bool running = host.OwnProcessAlive || host.OtherProcessAlive;
        bool[] there = { host.ServiceThere, host.FolderThere, running, host.ProfileThere, false };
        bool[] foreign = { host.ServiceForeign, host.FolderForeign || host.ExtraFile, false, false, false };
        bool manual = false;
        for (int i = 0; i < there.Length; i++)
        {
            ItemReport item = Item(report, (TrialItem)i);
            Expect(name + ": " + item.Item + " is not hidden", false, there[i] && item.Residue == Residue.None);
            Expect(name + ": " + item.Item + " is not invented", false, !there[i] && item.Residue == Residue.Present && item.Item != TrialItem.LogonRight);
            Expect(name + ": " + item.Item + " action", true, item.Residue == Residue.None ? item.Action == ManualAction.None
                : item.Residue == Residue.Unknown ? item.Action == ManualAction.Investigate : item.Action != ManualAction.None);
            Expect(name + ": " + item.Item + " of someone else is not ours to clean", false, foreign[i] && item.Action == ManualAction.Cleanup);
            Expect(name + ": " + item.Item + " is not to be cleaned while something runs", false, running && item.Action == ManualAction.Cleanup);
            manual |= item.Action != ManualAction.None;
        }
        Expect(name + ": manual action", manual || report.Key.MayRemain, report.ManualActionRequired);
        Expect(name + ": a key that is left is not hidden", false, host.KeyThere && !report.Key.MayRemain);
        Expect(name + ": the key is used at most once, and after the whole observation", true, host.Count("RunKey") <= 1
            && (host.RunningBeforeKey < 0 || host.RunningBeforeKey >= 35));
        Expect(name + ": no key means that none was used", true, report.Key.Outcome != KeyOutcome.NotAttempted || host.Count("RunKey") == 0);
        Expect(name + ": removal only after the key passed", true, report.Key.Outcome == KeyOutcome.Passed
            || host.Count("DeleteService") + host.Count("DeleteDirectory") == 0);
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

    // The service is stopped and judged as always, but nothing is removed.
    private static void CheckKey()
    {
        const string Left = " Service:Present:Cleanup Directory:Present:Cleanup Profile:Present:Cleanup";
        foreach (KeyOutcome outcome in new[] { KeyOutcome.Failed, KeyOutcome.FailedMayRemain, KeyOutcome.SignedMayRemain, KeyOutcome.Unknown })
        {
            KeyTrialResult answer = new KeyTrialResult(outcome);
            FakeHost used = null;
            TrialReport report = Check("key " + outcome, "Key passed" + Left,
                delegate(FakeHost h) { used = h; h.KeyAnswer = answer; h.LeavesKey = outcome != KeyOutcome.Failed; });
            Expect("key " + outcome + ": reported as it is, and the service is stopped", outcome + " 1 0",
                report.Key.Outcome + " " + used.Count("RequestStop") + " " + report.ExitCode);
            report = Check("key " + outcome + " and the service fails too", "Stop not-passed" + Left,
                delegate(FakeHost h) { h.KeyAnswer = answer; h.StopExitCode = 1066; });
            Expect("key " + outcome + " and the service fails too: both are reported", outcome + " 1066", report.Key.Outcome + " " + report.ExitCode);
        }
        TrialReport silent = Check("no answer about the key", "Key passed" + Left, delegate(FakeHost h) { h.KeyAnswer = null; });
        Expect("no answer about the key is unknown", KeyOutcome.Unknown, silent.Key.Outcome);
        TrialReport failed = Check("the key passes but the service does not", "Stop not-passed" + Left, delegate(FakeHost h) { h.StopExitCode = 1066; });
        Expect("the key passes but the service does not: the key", KeyOutcome.Passed, failed.Key.Outcome);
        List<string> healthy = HealthyCalls();
        failed = Check("the wrong process is connected", "Connect not-passed" + Left,
            delegate(FakeHost h) { h.FaultAt = healthy.IndexOf("Accept"); h.FaultKind = Fault.ThrowBefore; });
        Expect("the wrong process is connected: no key", KeyOutcome.NotAttempted, failed.Key.Outcome);
        Expect("the channel is there before the first change", true, healthy.IndexOf("OpenKeyChannel") < healthy.IndexOf("CreateDirectory"));
    }

    private static void CheckPreflight()
    {
        FakeHost untouched = new FakeHost();
        Expect("wrong artifact", "Artifact not-passed", Text(ServiceTrial.Run(untouched, Artifact, Hash(new byte[1]), Approved)));
        Expect("wrong artifact is not placed", false, untouched.Calls.Contains("CreateDirectory"));

        const string Elsewhere = @"D:\Program Files\MitomeinHyperVTrial418dc0f1\ServiceHost.exe";
        foreach (string path in new[] { null, "\"" + Approved + "\"", Approved.ToLowerInvariant(), Elsewhere })
        {
            // The host agrees with the approval, so only the fixed policy can refuse.
            FakeHost agreeing = new FakeHost { ProgramPath = path };
            Expect("approved path " + path, "Artifact not-passed", Text(ServiceTrial.Run(agreeing, Artifact, Hash(Artifact), path)));
            Expect("approved path " + path + ": no change", 0, agreeing.Calls.FindAll(delegate(string call) { return Array.IndexOf(Changing, call) >= 0; }).Count);
        }
        FakeHost other = new FakeHost { ProgramPath = Elsewhere };
        Expect("placed elsewhere", "Place not-passed Directory:Present:Investigate", Text(Run(other)));
        Expect("placed elsewhere: nothing is written", 0, other.Count("WriteFile"));
        FakeHost moved = new FakeHost { FaultAt = HealthyCalls().IndexOf("SetDemandStart"), Interfere = delegate(FakeHost h) { h.ProgramPath = Elsewhere; } };
        Expect("elsewhere before the start", "Enable not-passed Service:Present:Cleanup Directory:Present:Investigate", Text(Run(moved)));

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

    private static byte[] UsersEntry(AceQualifier qualifier, int mask, bool conditional)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor("O:BAG:BAD:(A;;FA;;;BA)");
        descriptor.DiscretionaryAcl.InsertAce(0, new CommonAce(AceFlags.None, qualifier, mask,
            new SecurityIdentifier("S-1-5-32-545"), conditional, conditional ? new byte[4] : null));
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    // Each right is added alone, because a wide mask is refused for any one of its bits.
    private static void CheckFileRights()
    {
        const int Read = 0x1200A9;
        Dictionary<string, byte[]> refused = new Dictionary<string, byte[]> {
            { "add file", UsersEntry(AceQualifier.AccessAllowed, Read | 0x2, false) },
            { "append or add directory", UsersEntry(AceQualifier.AccessAllowed, Read | 0x4, false) },
            { "write extended attributes", UsersEntry(AceQualifier.AccessAllowed, Read | 0x10, false) },
            { "delete child", UsersEntry(AceQualifier.AccessAllowed, Read | 0x40, false) },
            { "write attributes", UsersEntry(AceQualifier.AccessAllowed, Read | 0x100, false) },
            { "DELETE", UsersEntry(AceQualifier.AccessAllowed, Read | 0x10000, false) },
            { "WRITE_DAC", UsersEntry(AceQualifier.AccessAllowed, Read | 0x40000, false) },
            { "WRITE_OWNER", UsersEntry(AceQualifier.AccessAllowed, Read | 0x80000, false) },
            { "MAXIMUM_ALLOWED", UsersEntry(AceQualifier.AccessAllowed, Read | 0x2000000, false) },
            { "GENERIC_ALL", UsersEntry(AceQualifier.AccessAllowed, Read | 0x10000000, false) },
            { "GENERIC_WRITE", UsersEntry(AceQualifier.AccessAllowed, Read | 0x40000000, false) },
            { "deny entry", UsersEntry(AceQualifier.AccessDenied, 0x1, false) },
            { "conditional entry", UsersEntry(AceQualifier.AccessAllowed, Read, true) },
        };
        FakeHost plain = new FakeHost { ParentBytes = UsersEntry(AceQualifier.AccessAllowed, Read, false) };
        Expect("read and execute alone is accepted", TrialStage.Completed, Run(plain).Stage);
        foreach (KeyValuePair<string, byte[]> each in refused)
        {
            byte[] bytes = each.Value;
            Check("parent: " + each.Key, "Preflight not-passed", delegate(FakeHost h) { h.ParentBytes = bytes; });
            Check("directory: " + each.Key, "Place not-passed Directory:Present:Investigate",
                delegate(FakeHost h) { h.AlterPlacement = delegate(PlacementFacts f) { f.DirectoryDescriptor = bytes; }; });
            Check("file: " + each.Key, "Place not-passed Directory:Present:Investigate",
                delegate(FakeHost h) { h.AlterPlacement = delegate(PlacementFacts f) { f.FileDescriptor = bytes; }; });
        }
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
            Check("placement " + i, "Place not-passed Directory:Present:Investigate", delegate(FakeHost h) { h.AlterPlacement = alter; });
            // The same change appears only later: before the start, before the removal, before the files go.
            string[] later = { "Enable not-passed Service:Present:Cleanup", "Recheck passed Service:Present:Cleanup", "RemoveFiles passed" };
            for (int reading = 2; reading <= 4; reading++)
            {
                int from = reading;
                FakeHost host = new FakeHost { AlterPlacement = alter, AlterPlacementFrom = from };
                TrialReport report = Run(host);
                string name = "placement " + i + " at reading " + from;
                Expect(name, later[from - 2] + " Directory:Present:Investigate" + (from > 2 ? " Profile:Present:Cleanup" : ""), Text(report));
                Expect(name + ": start, service and files", (from > 2 ? 1 : 0) + " " + (from > 3 ? 1 : 0) + " 0",
                    host.Count("Start") + " " + host.Count("DeleteService") + " " + host.Count("DeleteDirectory"));
                CheckInvariants(name, host, report);
            }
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
        const string Items = "Service:Present:Investigate Directory:Present:Investigate Process:";
        const string InUse = " not-passed " + Items + "Present:Investigate Profile:Present:Investigate";
        const string Unclear = " not-passed " + Items + "Unknown:Investigate Profile:Present:Investigate";
        TrialReport refused = Check("service refuses its token", "Observe" + Left + Profile,
            delegate(FakeHost h) { h.ExitsAfter = 1; h.ExitCode = 1066; h.SpecificExitCode = 0xE0980004; });
        Expect("its code is reported", "1066 " + 0xE0980004, refused.ExitCode + " " + refused.SpecificExitCode);
        refused = Check("service ends before its process can be opened", "Start" + Unclear,
            delegate(FakeHost h) { h.ExitsAtOnce = true; h.ExitCode = 1066; h.SpecificExitCode = 0xE0980004; });
        Expect("the code of that start is reported too", "1066 " + 0xE0980004, refused.ExitCode + " " + refused.SpecificExitCode);
        Check("late provider failure", "Observe" + Left + Profile,
            delegate(FakeHost h) { h.ExitsAfter = 30; h.ExitCode = 1066; h.SpecificExitCode = 0xE0980013; });
        Check("stops with an error", "Stop" + Left + Profile, delegate(FakeHost h) { h.StopExitCode = 1066; });
        Check("STOPPED but its process remains", "Stop" + InUse, delegate(FakeHost h) { h.ProcessLingers = true; });
        Check("status cannot be read", "Start" + InUse, delegate(FakeHost h) { h.HidesStatus = true; });
        Check("status cannot be read and the process is unknown", "Start" + Unclear, delegate(FakeHost h) { h.HidesStatus = h.HidesProcess = true; });

        // Limits: 40 seconds to start, 30 to stop, 35 of observation, 10 for the removal. A failed
        // stop is waited for once more. The rest is the second that each change of the fake takes.
        CheckWait("never running", "Start" + InUse, 70, delegate(FakeHost h) { h.HangsInStart = true; });
        TrialReport hung = CheckWait("does not stop", "Stop" + InUse, 96, delegate(FakeHost h) { h.IgnoresStop = true; });
        Expect("no exit code without STOPPED", null, hung.ExitCode);
        CheckWait("deletion stays pending", "RemoveService passed " + Items + "Unknown:Investigate Profile:Present:Investigate", 47,
            delegate(FakeHost h) { h.StaysMarked = true; });
    }

    private static TrialReport CheckWait(string name, string expected, int seconds, Action<FakeHost> arrange)
    {
        FakeHost used = null;
        TrialReport report = Check(name, expected, delegate(FakeHost h) { used = h; arrange(h); });
        Expect(name + ": waits about " + seconds + " seconds", true, Math.Abs(used.Elapsed.TotalSeconds - seconds) <= 2);
        return report;
    }

    // What someone else started is neither stopped nor taken for the result of this run.
    private static void CheckAttribution()
    {
        const string Left = "Service:Present:Investigate Directory:Present:Investigate Process:Present:Investigate Profile:Present:Investigate";
        List<string> healthy = HealthyCalls();
        Action<FakeHost> replace = delegate(FakeHost h) { h.Replace(); };
        FakeHost used = null;
        TrialReport report = Check("another process instead of ours at the open", "Start not-passed " + Left,
            delegate(FakeHost h) { used = h; h.FaultAt = healthy.IndexOf("OpenProcess"); h.Interfere = replace; });
        Expect("it is not stopped, and has no code", "0 ", used.Count("RequestStop") + " " + report.ExitCode);
        report = Check("ours cannot be opened", "Start not-passed " + Left, delegate(FakeHost h) { used = h; h.HidesProcess = true; });
        Expect("so it is not stopped either", "0 ", used.Count("RequestStop") + " " + report.ExitCode);
        report = Check("another process while observing", "Observe not-passed " + Left,
            delegate(FakeHost h) { used = h; h.FaultAt = healthy.IndexOf("Accept") - 1; h.Interfere = replace; });
        Expect("nor is that one", "0 ", used.Count("RequestStop") + " " + report.ExitCode);
        Check("restarted after the service passed", "Recheck passed " + Left,
            delegate(FakeHost h) { h.FaultAt = healthy.IndexOf("InspectRemoval"); h.Interfere = delegate(FakeHost x) { x.Restart(); }; });

        report = Check("the start fails without effect", "Start not-passed Service:Present:Investigate Directory:Present:Investigate Process:Unknown:Investigate",
            delegate(FakeHost h) { h.FaultAt = healthy.IndexOf("Start"); h.FaultKind = Fault.ThrowBefore; });
        Expect("a service that never ran has no exit code", null, report.ExitCode);

        // What this run made and did not remove is not reported as gone.
        Check("ours vanished", "Restrict not-passed Service:Unknown:Investigate Directory:Unknown:Investigate", delegate(FakeHost h) {
            h.FaultAt = healthy.IndexOf("SetSid"); h.FaultKind = Fault.ThrowBefore;
            h.Interfere = delegate(FakeHost x) { x.ServiceThere = x.FolderThere = false; }; });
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
        CheckKey();
        CheckPreflight();
        CheckFileRights();
        CheckReadBack();
        CheckService();
        CheckAttribution();
        CheckEveryFailure();
        CheckEveryInterference();
        CheckBoundary(args[0]);
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed ({0})" : "{1} of {0} failed", checks, failures);
        return failures == 0 ? 0 : 1;
    }
}
