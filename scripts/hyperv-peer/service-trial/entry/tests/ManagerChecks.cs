using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

// The leading fields of plan_t in fake-scm.c. The rest stays zero.
[StructLayout(LayoutKind.Sequential, Size = 256)]
internal struct ServicePlan { public int FaultAt, Fault, Error, Act; }

// Runs the built TrialManager.exe through its entry point, on the synthetic computer of the joined
// trial. Only what a caller can see is checked: output, exit code and what happened to the computer.
internal static class ManagerChecks
{
    private const string Parent = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)";
    private const string Protected = "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
    private const string Service = "O:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
    private const string ServiceSid = "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const string Run = @"C:\Program Files\MitomeinHyperVTrialLaunch";
    private const string Variables = "SystemRoot=C:\\Windows\nwindir=C:\\Windows\nSystemDrive=C:\nPATH=C:\\Windows\\System32;C:\\Windows\n"
        + "TEMP=" + Run + "\nTMP=" + Run + "\n";
    private const int Folder = 0, Manager = 1, Payload = 2;
    private static readonly byte[] Artifact = { 77, 90, 1, 2, 3 };
    private static readonly string[] Items = { "Service", "Directory", "Process", "Profile", "LogonRight" };
    private static readonly string[] Refusals = { "Argument", "Platform", "Elevation", "Location", "Environment", "Payload", "Output" };
    private static readonly string[] Stages = { "Artifact", "Preflight", "Place", "Register", "Restrict", "Enable", "Start",
        "Observe", "Stop", "Recheck", "RemoveService", "RemoveFiles", "Completed", "NotRun", "Connect", "Key" };
    private static readonly string[] Keys = { "NotAttempted", "Passed", "Failed", "FailedMayRemain", "SignedMayRemain", "Unknown" };
    private static readonly string[] States = { "Unknown/Investigate", "None/None", "Present/Investigate", "Present/Cleanup" };
    private static readonly HashSet<string> seen = new HashSet<string>();
    private static readonly string Hash = HashOf(Artifact);
    private static MethodInfo entry;
    private static int failures, runs;
    private static bool held;

    [DllImport("fake")] private static extern void join_reset(byte[] parent, int parentSize, string folder, ref ServicePlan plan,
        byte[] service, int serviceSize, int serviceExists, string sid);
    [DllImport("fake")] private static extern void join_plan_files(int fault, int at, int action);
    [DllImport("fake")] private static extern int join_file_calls();
    [DllImport("fake")] private static extern int join_open_handles();
    [DllImport("fake")] private static extern int join_violations();
    [DllImport("fake")] private static extern void pipe_reset(int peer, int fault);
    [DllImport("fake")] private static extern int pipe_peers();
    [DllImport("fake")] private static extern int pipe_calls();
    [DllImport("fake")] private static extern void key_reset(int plan);
    [DllImport("fake")] private static extern int key_left();
    [DllImport("fake", EntryPoint = "manager_left")] private static extern int fake_left();
    [DllImport("fake")] private static extern int fake_get(int what);
    [DllImport("fake")] private static extern IntPtr fake_calls();
    [DllImport("fake")] private static extern void run_reset(byte[] security, int size, byte[] content, int length);
    [DllImport("fake")] private static extern void run_protect(int which, byte[] security, int size);
    [DllImport("fake")] private static extern void run_rename(int which, string name);
    [DllImport("fake")] private static extern void run_attributes(int which, uint attributes);
    [DllImport("fake")] private static extern void run_links(int which);
    [DllImport("fake")] private static extern void run_size(uint size);
    [DllImport("fake")] private static extern void run_extra(string name);
    [DllImport("fake")] private static extern void run_missing_ids();
    [DllImport("fake")] private static extern int run_intact();
    [DllImport("fake")] private static extern void start_reset();
    [DllImport("fake")] private static extern void start_machine(int process, int native);
    [DllImport("fake")] private static extern void start_token(int type, int administrators);
    [DllImport("fake")] private static extern void start_paths(string program, string directory);
    [DllImport("fake")] private static extern void start_environment(string text);
    [DllImport("fake")] private static extern void start_console(int usable);
    [DllImport("fake")] private static extern int run_hold();
    [DllImport("fake")] private static extern void run_release();
    [DllImport("fake")] private static extern void start_fail(int at);
    [DllImport("fake")] private static extern int start_count();
    [DllImport("fake")] private static extern int start_open();

    private sealed class Outcome
    {
        // Code is what a starter makes of the exit code: 0, 10, 20, 30 or 40.
        public int ExitCode, Code, FileCalls;
        public string Text, Receipt;
        public readonly Dictionary<string, string> Values = new Dictionary<string, string>();
        public string this[string name] { get { string value; return Values.TryGetValue(name, out value) ? value : "(missing)"; } }
    }

    private sealed class BrokenWriter : StringWriter
    {
        private int left;
        public BrokenWriter(int writes) { left = writes; }
        public override void Write(string value) { if (left-- <= 0) throw new IOException(); base.Write(value); }
        public override void WriteLine(string value) { Write(value + NewLine); }
    }

    public static void Expect(string name, object expected, object actual)
    {
        if (Equals(expected, actual)) return;
        failures++;
        Console.Error.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static string HashOf(byte[] content)
    {
        using (SHA256 sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(content)).Replace("-", "").ToLowerInvariant();
    }

    private static byte[] Bytes(string sddl, string owner = null)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        if (owner != null) descriptor.Owner = new SecurityIdentifier(owner); // Mono cannot parse a full SID before "D:".
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void Reset(int faultAt = -1, int fault = 0, int act = 0, bool exists = false)
    {
        ServicePlan plan = new ServicePlan { FaultAt = faultAt, Fault = fault, Error = 1726, Act = act };
        byte[] parent = Bytes(Parent), service = Bytes(Service), own = Bytes(Protected);
        join_reset(parent, parent.Length, "plain", ref plan, service, service.Length, exists ? 1 : 0, ServiceSid);
        run_reset(own, own.Length, Artifact, Artifact.Length);
        start_reset();
        start_environment(Variables);
    }

    private static int ServiceCalls { get { return Marshal.PtrToStringAnsi(fake_calls()).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Length; } }

    private static Outcome Start(string name, StringWriter output, params string[] args)
    {
        Outcome outcome = new Outcome();
        TextWriter console = Console.Out;
        runs++;
        Console.SetOut(output);
        try { outcome.ExitCode = (int)entry.Invoke(null, new object[] { args }); }
        finally { Console.SetOut(console); }
        outcome.Text = output.ToString();
        foreach (string line in outcome.Text.Split(new[] { Environment.NewLine }, StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = line.IndexOf('=');
            outcome.Values.Add(line.Substring(0, separator), line.Substring(separator + 1));
        }
        Expect(name + ": exit code", ExpectedExitCode(outcome).ToString("X8"), outcome.ExitCode.ToString("X8"));
        outcome.Code = Classify(outcome.ExitCode);
        if (outcome.ExitCode >> 20 != 0x53D && outcome.ExitCode != 40) seen.Add(outcome["stage"]);
        foreach (char c in outcome.Text)
            if (c > '~' || c == '\\' || c == ' ') { Expect(name + ": fixed words only", "", outcome.Text); break; }
        Expect(name + ": no SID", false, outcome.Text.Contains("S-1-"));
        if (held) run_release();
        Expect(name + ": open handles", 0, join_open_handles() + start_open());
        Expect(name + ": violations", 0, join_violations());
        Expect(name + ": its own directory is untouched", 1, run_intact());
        outcome.FileCalls = join_file_calls(); // The reader makes more.
        outcome.Receipt = ReceiptChecks.CheckRun(name, outcome.ExitCode, outcome.Values);
        return outcome;
    }

    // Decode independently per docs/contracts/hyperv-peer/service-trial.html#manager-exit-code.
    // The exit code must say what the output says.
    private static int ExpectedExitCode(Outcome outcome)
    {
        if (outcome["result"] == "NotRun")
            return 0x53D00000 + 0x8000 * (1 + Array.IndexOf(Refusals, outcome["refused"]));
        if (outcome["output"] != "Complete") return 40;
        int code = 0x53000000 + 0x100000 * Array.IndexOf(Stages, outcome["stage"]);
        if (outcome["changeAttempted"] == "True") code += 0x80000;
        if (outcome["servicePassed"] == "True") code += 0x40000;
        code += 0x8000 * Array.IndexOf(Keys, outcome["key.outcome"]);
        for (int i = 0, unit = 1; i < Items.Length; i++, unit *= 8)
            code += unit * Array.IndexOf(States, outcome["residue." + Items[i]] + "/" + outcome["action." + Items[i]]);
        return code;
    }

    private static int Classify(int code)
    {
        if (code >> 24 != 0x53) return code;
        int stage = code >> 20 & 15;
        if (stage == 13) return 20;
        if (stage != 12 || (code & 0x78000) != 0x48000) return 30;
        return (code & 0x7FFF) == 0x1249 ? 0 : 10;
    }

    private static Outcome Start(string name) { return Start(name, new StringWriter(), Hash); }

    private static void ExpectAllUnknown(string name, Outcome outcome)
    {
        foreach (string item in Items)
            Expect(name + ": " + item, "Unknown Investigate", outcome["residue." + item] + " " + outcome["action." + item]);
        Expect(name + ": manual action", "True", outcome["manualActionRequired"]);
        Expect(name + ": not complete", false, outcome.Values.ContainsKey("output"));
    }

    private static void ExpectRefused(string name, string reason, params string[] args)
    {
        Outcome outcome = Start(name, new StringWriter(), args.Length == 0 ? new[] { Hash } : args);
        Expect(name, "20 NotRun " + reason + " False", outcome.Code + " " + outcome["result"] + " " + outcome["refused"] + " " + outcome["changeAttempted"]);
        Expect(name + ": not begun", false, outcome.Values.ContainsKey("run"));
        Expect(name + ": the service manager was not asked", 0, ServiceCalls);
        ExpectAllUnknown(name, outcome);
        if (reason != "Output") Expect(name + ": no receipt was made", -1, ReceiptChecks.Size);
    }

    // The key part fails after it has asked for a key, which may remain.
    public static int FailedRun()
    {
        Reset();
        key_reset(2);
        return Start("a failed key").ExitCode;
    }

    private static void CheckArguments()
    {
        string[][] wrong = { new string[0], new[] { "" }, new[] { Hash, Hash }, new[] { Hash.Substring(1) }, new[] { Hash + "0" },
            new[] { "g" + Hash.Substring(1) }, new[] { " " + Hash.Substring(1) }, new[] { "0x" + Hash.Substring(2) } };
        for (int i = 0; i < wrong.Length; i++)
        {
            Reset();
            Outcome outcome = Start("argument " + i, new StringWriter(), wrong[i]);
            Expect("argument " + i, "20 Argument", outcome.Code + " " + outcome["refused"]);
            ExpectAllUnknown("argument " + i, outcome);
        }
        Reset();
        Expect("upper-case digits", 10, Start("upper-case digits", new StringWriter(), Hash.ToUpperInvariant()).Code);
    }

    private static void CheckStart()
    {
        foreach (int[] machines in new[] { new[] { 0, 0xAA64 }, new[] { 0x14C, 0x8664 }, new[] { 0, 0 } })
        {
            Reset();
            start_machine(machines[0], machines[1]);
            ExpectRefused("machine " + machines[0] + "/" + machines[1], "Platform");
        }
        // Default, for SYSTEM or without UAC, limited, and full without enabled administrators.
        foreach (int[] token in new[] { new[] { 1, 1 }, new[] { 3, 0 }, new[] { 3, 1 }, new[] { 2, 0 } })
        {
            Reset();
            start_token(token[0], token[1]);
            ExpectRefused("token " + token[0] + "/" + token[1], "Elevation");
        }

        foreach (string changed in new[] {
            Variables + "COR_ENABLE_PROFILING=1\n", Variables + "COMPlus_Version=v2.0.50727\n", Variables + "Harmless=1\n",
            Variables + "path=C:\\Windows\\System32;C:\\Windows\n", Variables.Replace("windir=C:\\Windows\n", ""),
            Variables.Replace("SystemDrive=C:\n", ""), Variables.Replace("SystemDrive=C:", "SystemDrive=D:"),
            Variables.Replace("SystemRoot=C:\\Windows", "SystemRoot=C:\\Other"), Variables.Replace("PATH=", "PATH=C:\\Tools;"),
            Variables.Replace("TEMP=" + Run, "TEMP=C:\\Temp"), Variables.Replace("TMP=" + Run, "TMP="), "",
        })
        {
            Reset();
            start_environment(changed);
            ExpectRefused("environment " + changed.Replace("\n", "|"), "Environment");
        }
        Reset();
        start_environment("=C:=C:\\Windows\n" + Variables.ToUpperInvariant());
        Expect("names and values in another case", 10, Start("names and values in another case").Code);
    }

    private static void CheckDirectory()
    {
        Dictionary<string, Action> wrong = new Dictionary<string, Action> {
            { "another current directory", delegate { start_paths(Run + @"\TrialManager.exe", @"C:\Windows\System32"); } },
            { "another program name", delegate { run_rename(Manager, "Other.exe"); start_paths(Run + @"\Other.exe", Run); } },
            { "a directory elsewhere", delegate { start_paths(@"C:\Users\TrialManager.exe", @"C:\Users"); } },
            { "the parent itself", delegate { start_paths(@"C:\Program Files\TrialManager.exe", @"C:\Program Files"); } },
            { "the directory of the trial", delegate { run_rename(Folder, "MitomeinHyperVTrial418dc0f1");
                start_paths(@"C:\Program Files\MitomeinHyperVTrial418dc0f1\TrialManager.exe", @"C:\Program Files\MitomeinHyperVTrial418dc0f1"); } },
            { "a path that resolves differently", delegate { run_rename(Folder, "mitomeinhypervtriallaunch"); } },
            { "a configuration file", delegate { run_extra("TrialManager.exe.config"); } },
            { "a library", delegate { run_extra("userenv.dll"); } },
            { "no payload", delegate { run_rename(Payload, "Other.exe"); } },
            { "payload in another case", delegate { run_rename(Payload, "trialpayload.exe"); } },
            { "a linked directory", delegate { run_attributes(Folder, 0x410); } },
            { "a linked manager", delegate { run_links(Manager); } },
            { "no file identity", run_missing_ids },
        };
        foreach (KeyValuePair<string, Action> change in wrong)
        {
            Reset();
            change.Value();
            ExpectRefused(change.Key, "Location");
        }

        string[] weak = { "D:(A;;FA;;;BA)", "O:BUD:(A;;FA;;;BA)", "O:BAD:(A;;FA;;;BA)(A;;0x1301bf;;;BU)",
            "O:BAD:(D;;FA;;;BU)(A;;FA;;;BA)", "O:BA" };
        for (int which = Folder; which <= Payload; which++)
        {
            foreach (string sddl in weak)
            {
                Reset();
                byte[] bytes = Bytes(sddl, sddl[0] == 'D' ? TrustedInstaller : null);
                run_protect(which, bytes, bytes.Length);
                ExpectRefused("protection " + which + " " + sddl, which == Payload ? "Payload" : "Location");
            }
            Reset();
            byte[] system = Bytes("O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)");
            run_protect(which, system, system.Length);
            Expect("owned by SYSTEM " + which, 10, Start("owned by SYSTEM " + which).Code);
        }
    }

    private static void CheckPayload()
    {
        Reset();
        held = run_hold() == 1;
        Expect("both files can be held", true, held);
        Expect("files held by the starter", 10, Start("files held by the starter").Code);
        held = false;
        Reset();
        ExpectRefused("another approved hash", "Payload", HashOf(new byte[] { 1 }));
        foreach (uint size in new uint[] { 0, 4, 1024 * 1024 + 1, uint.MaxValue })
        {
            Reset();
            run_size(size);
            ExpectRefused("payload of " + size, "Payload");
        }
        Reset();
        run_links(Payload);
        ExpectRefused("a linked payload", "Payload");
        Reset();
        run_attributes(Payload, 0x480);
        ExpectRefused("a payload behind a link", "Payload");
        Reset();
        run_attributes(Payload, 0x10);
        ExpectRefused("a directory as payload", "Payload");
    }

    private static void CheckReports()
    {
        Reset();
        Outcome healthy = Start("healthy");
        string[] lines = healthy.Text.Split(new[] { Environment.NewLine }, StringSplitOptions.None);
        // The whole contract with the reader of the output.
        Expect("healthy", "run=Starting result=Reported refused=None stage=Completed changeAttempted=True servicePassed=True "
            + "exitCode=0x00000000 specificExitCode=0x00000000 "
            + "key.outcome=Passed key.mayRemain=False key.stage=Completed key.check=None key.status=0x00000000 key.reopen=Denied "
            + "key.reopenStatus=NotRecorded key.useStarted=True key.service=Passed key.createAttempted=True key.finalize=Succeeded key.deleteStatus=0x00000000 "
            + "key.absenceStatus=0x80090016 key.releaseFailed=False key.initialProtection=unconfirmed residue.Service=None action.Service=None residue.Directory=None "
            + "action.Directory=None residue.Process=None action.Process=None residue.Profile=Present action.Profile=Cleanup "
            + "residue.LogonRight=None action.LogonRight=None manualActionRequired=True output=Complete ", string.Join(" ", lines));
        Expect("healthy: code", "53CC9649 10", healthy.ExitCode.ToString("X8") + " " + healthy.Code);
        string[] calls = Marshal.PtrToStringAnsi(fake_calls()).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        Expect("healthy: created once", 1, Array.FindAll(calls, delegate(string call) { return call == "CreateService"; }).Length);
        int files = healthy.FileCalls, queries = start_count(), lost = 0;
        Expect("healthy: receipt", "Recovered 0", healthy.Receipt);
        string original = ReceiptChecks.Content;
        foreach (string field in new[] { "deleteStatus=0x00000000", "absenceStatus=0x80090016" })
        {
            ReceiptChecks.Content = original.Replace(field, field.Split('=')[0] + "=0x80090010");
            Expect("contradictory success: " + field, "Invalid 33", ReceiptChecks.Read(healthy.ExitCode));
        }
        ReceiptChecks.Content = original.Replace("0x53CC9649", "0x53F89649");
        Expect("key stage cannot be passed", "Invalid 33", ReceiptChecks.Read(0x53F89649));

        Reset();
        ReceiptChecks.Content = "earlier";
        ExpectRefused("an earlier receipt", "Output");
        Expect("an earlier receipt: kept", "earlier", ReceiptChecks.Content);

        Reset(exists: true);
        Outcome existing = Start("same service");
        Expect("same service", "30 Preflight False Present Investigate Complete", existing.Code + " " + existing["stage"] + " "
            + existing["changeAttempted"] + " " + existing["residue.Service"] + " " + existing["action.Service"] + " " + existing["output"]);
        Expect("same service: code", "5310124A", existing.ExitCode.ToString("X8"));
        Expect("same service: no exit code", "NotRecorded", existing["exitCode"]);

        // Every query about the start and every file call fails once. A refusal must leave nothing.
        // The last query is about the console again, right before the report.
        for (int at = 0; at < queries - 1; at++)
        {
            Reset();
            start_fail(at);
            Outcome refused = Start("start query " + at);
            Expect("start query " + at, "20 NotRun", refused.Code + " " + refused["result"]);
            Expect("start query " + at + ": nothing was made", "0 0", ServiceCalls + " " + (fake_left() & 3));
        }
        Reset();
        start_fail(queries - 1);
        Outcome gone = Start("the console is gone at the end");
        Expect("the console is gone at the end", "40 run=Starting", gone.ExitCode + " " + gone.Text.Trim());
        Expect("the console is gone at the end: receipt", "Unbound 10", gone.Receipt);
        Expect("the console is gone at the end: the trial was finished", "0 0", fake_get(0) + " " + (fake_left() & 3));
        for (int at = 0; at < files; at++)
        {
            Reset();
            join_plan_files(at, -1, 0);
            if (CheckHonest("file call " + at).Receipt == "Incomplete 31") lost++;
        }
        // The write itself. The trial and its exit code are the same without the receipt.
        Expect("file calls that cost the receipt", 1, lost);
        for (int at = 0; at < calls.Length; at++)
        {
            for (int fault = 1; fault <= 2; fault++)
            {
                Reset(at, fault);
                CheckHonest("service call " + at + " fault " + fault);
            }
            Reset(at, 0, 3); // Someone else's process takes the place of ours.
            CheckHonest("service call " + at + " replaced process");
        }
    }

    private static void CheckKey()
    {
        Reset();
        Start("the pipe of a healthy run");
        int calls = pipe_calls();
        for (int at = 0; at < calls; at++)
        {
            Reset();
            pipe_reset(0, at);
            CheckHonest("pipe call " + at);
        }
        for (int peer = 1; peer < pipe_peers(); peer++)
        {
            Reset();
            pipe_reset(peer, -1);
            CheckHonest("peer " + peer);
        }
        string[] codes = { null, "53FD165B", "53FD965B", "53FE165B", "53FE965B", "53FE965B" };
        for (int plan = 1; plan < codes.Length; plan++)
        {
            Reset();
            key_reset(plan);
            CheckHonest("key plan " + plan);
            Reset();
            key_reset(plan);
            Expect("key plan " + plan + ": code", codes[plan], Start("key plan " + plan).ExitCode.ToString("X8"));
        }
    }

    private static Outcome CheckHonest(string name)
    {
        Outcome outcome = Start(name);
        bool service = fake_get(0) != 0, folder = (fake_left() & 3) != 0, running = fake_get(1) != 0 || fake_get(6) != 0;
        Expect(name + ": service", false, service && outcome["residue.Service"] == "None");
        Expect(name + ": directory", false, folder && outcome["residue.Directory"] == "None");
        Expect(name + ": process", false, running && outcome["residue.Process"] == "None");
        bool manual = false;
        foreach (string item in Items)
        {
            Expect(name + ": " + item + " is named", true, outcome.Values.ContainsKey("residue." + item) && outcome.Values.ContainsKey("action." + item));
            manual |= outcome["action." + item] != "None";
        }
        bool keyLeft = outcome["key.mayRemain"] == "True";
        Expect(name + ": the key", false, key_left() != 0 && !keyLeft);
        manual |= keyLeft;
        Expect(name + ": manual action", manual.ToString(), outcome["manualActionRequired"]);
        bool finished = outcome["stage"] == "Completed" && outcome["servicePassed"] == "True";
        Expect(name + ": code", outcome["result"] == "NotRun" ? 20 : !finished ? 30 : manual ? 10 : 0, outcome.Code);
        if (outcome["result"] == "NotRun") Expect(name + ": nothing was made", "0 False", ServiceCalls + " " + folder);
        return outcome;
    }

    private static void CheckLostOutput()
    {
        Reset();
        start_console(0);
        Outcome silent = Start("no console");
        Expect("no console", "40  0 0", silent.ExitCode + " " + silent.Text + " " + ServiceCalls + " " + (fake_left() & 3));
        Expect("no console: receipt", "Absent 30", silent.Receipt);
        Reset();
        Outcome early = Start("no output at all", new BrokenWriter(0), Hash);
        Expect("no output at all", "40 0 0", early.Code + " " + ServiceCalls + " " + (fake_left() & 3));
        Expect("no output at all: receipt", "Incomplete 31", early.Receipt);
        Reset();
        Outcome late = Start("the report is lost", new BrokenWriter(1), Hash);
        Expect("the report is lost", "40 run=Starting", late.Code + " " + late.Text.Trim());
        Expect("the report is lost: receipt", "Unbound 10", late.Receipt);
    }

    // What the trial cannot be made to report here, given to the encoder directly. Null if it refuses.
    private static string Encode(int stage, bool changed, bool passed, params int[] items)
    {
        return Encode(stage, changed, passed, stage >= 11 ? "Passed" : "NotAttempted", items);
    }

    private static string Encode(int stage, bool changed, bool passed, string key, int[] items)
    {
        Assembly manager = entry.DeclaringType.Assembly;
        const BindingFlags Any = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance;
        Type item = manager.GetType("ItemReport"), report = manager.GetType("TrialReport");
        Array list = Array.CreateInstance(item, items.Length / 3);
        for (int i = 0; i < list.Length; i++)
            list.SetValue(item.GetConstructors(Any)[0].Invoke(new[] { Enum.ToObject(manager.GetType("TrialItem"), items[3 * i]),
                Enum.ToObject(manager.GetType("Residue"), items[3 * i + 1]), Enum.ToObject(manager.GetType("ManualAction"), items[3 * i + 2]) }), i);
        object value = report.GetConstructors(Any)[0].Invoke(new[] { Enum.ToObject(manager.GetType("TrialStage"), stage), changed, passed, null, null, list,
            manager.GetType("KeyTrialResult").GetConstructors(Any)[0].Invoke(new[] { Enum.Parse(manager.GetType("KeyOutcome"), key),
                new KeyValuePair<string, string>[0] }) });
        try { return ((int)manager.GetType("ResultCode").GetMethod("Of", Any, null, new[] { report }, null).Invoke(null, new[] { value })).ToString("X8"); }
        catch (TargetInvocationException) { return null; }
    }

    private static void CheckEncoder()
    {
        Expect("nothing left", "53CC9249", Encode(14, true, true, 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 1, 1));
        Expect("artifact, all unknown", "53000000", Encode(0, false, false, 0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0, 4, 0, 0));
        Expect("in another order", "53CC9649", Encode(14, true, true, 4, 1, 1, 3, 2, 2, 2, 1, 1, 1, 1, 1, 0, 1, 1));
        Expect("unknown stage", null, Encode(15, true, true, 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 1, 1));
        Expect("missing item", null, Encode(14, true, true, 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1));
        Expect("item given twice", null, Encode(14, true, true, 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 3, 1, 1));
        Expect("extra item", null, Encode(14, true, true, 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 1, 1, 4, 2, 0));
        // Every pair of residue and action that has no number.
        foreach (int[] pair in new[] { new[] { 0, 1 }, new[] { 0, 2 }, new[] { 1, 0 }, new[] { 1, 2 }, new[] { 2, 1 }, new[] { 3, 0 } })
            Expect("pair " + pair[0] + "/" + pair[1], null, Encode(14, true, true, 0, pair[0], pair[1], 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 1, 1));
        // Stages are given by their place in the enum. Every pair with a key result: what each stage allows.
        string[] stages = { "Artifact", "Preflight", "Place", "Register", "Restrict", "Enable", "Start", "Observe", "Connect",
            "Key", "Stop", "Recheck", "RemoveService", "RemoveFiles", "Completed" };
        for (int stage = 0; stage < stages.Length; stage++)
            foreach (string key in Keys)
            {
                bool fits = stage < 9 ? key == "NotAttempted" : stage == 9 ? key != "NotAttempted" && key != "Passed"
                    : stage == 10 ? key != "NotAttempted" : key == "Passed";
                string code = !fits ? null : (0x53081249 + 0x100000 * Array.IndexOf(Stages, stages[stage]) + 0x8000 * Array.IndexOf(Keys, key)).ToString("X8");
                Expect("key " + key + " at " + stages[stage], code,
                    Encode(stage, true, false, key, new[] { 0, 1, 1, 1, 1, 1, 2, 1, 1, 3, 1, 1, 4, 1, 1 }));
            }
        // Artifact is refused before the trial and is covered above.
        foreach (string stage in Stages)
            if (stage != "Artifact" && stage != "NotRun") Expect("a trial ended at " + stage, true, seen.Contains(stage));
    }

    public static int Main(string[] args)
    {
        entry = Assembly.LoadFrom(args[0]).EntryPoint;
        ReceiptChecks.Reader = Assembly.LoadFrom(args[1]).EntryPoint;
        CheckArguments();
        CheckStart();
        CheckDirectory();
        CheckPayload();
        CheckReports();
        CheckKey();
        CheckLostOutput();
        ReceiptChecks.CheckReader();
        CheckEncoder();
        Console.WriteLine(failures == 0 ? "manager-checks-passed ({0} runs)" : "{1} failures in {0} runs", runs, failures);
        return failures == 0 ? 0 : 1;
    }
}
