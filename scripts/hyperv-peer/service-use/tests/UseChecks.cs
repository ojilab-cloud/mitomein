using System;
using System.Collections.Generic;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

// Offline checks of the joined use-time path against in-memory Winsock, logon and WMI stand-ins.
// Generations are synthetic, so nothing here is evidence about Windows or a real VM.
internal static class UseChecks
{
    [DllImport("Ws2_32.dll")]
    private static extern void synthetic_reset(byte[] vm, int family, byte[] request, int length,
        int receiveChunk, int end, int delay, int sendChunk, int resetOnSend);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_nonces(int first, int second);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_reconnect();
    [DllImport("Ws2_32.dll")] private static extern void synthetic_refuse_bind();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_listens();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_accepts();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_startups();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_open();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_bad_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_sent(byte[] output);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_service(byte[] output);
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_open(int ok);
    [DllImport("fake")] private static extern void fake_console(int session);
    [DllImport("fake")] private static extern int fake_leaks();
    [DllImport("scm", EntryPoint = "fake_reset")] private static extern void scm_reset(uint[] scenario);
    [DllImport("scm", EntryPoint = "fake_events")] private static extern IntPtr scm_events();
    [DllImport("scm", EntryPoint = "fake_abandon")] private static extern void scm_abandon();
    [DllImport("scm", EntryPoint = "fake_stop")] private static extern void scm_stop();
    [DllImport("scm", EntryPoint = "fake_session")] private static extern int scm_session(int type, int session);

    private const string Human = "S-1-5-21-1-2-3-1001", UseHeader = "mitomein-hyperv-guest-use-request-v2\n",
        ResponseHeader = "mitomein-hyperv-guest-use-response-v2\n";
    private static readonly Guid Vm = new Guid("0a1b2c3d-1111-2222-3333-444455556666");
    private static readonly string Key = new string('A', 43);
    private const int Disconnect = 2, Logon = 5, Logoff = 6, Lock = 7, Unlock = 8;
    private static int failures;

    // One attempt. The defaults describe a request that is answered.
    private sealed class Scene
    {
        public Guid Peer = Vm;
        public string Header = UseHeader;
        // Read before and after reception, before signing and after the second nonce came back.
        public readonly string[] Runs = { "run-1", "run-1", "run-1", "run-1" };
        // Happens at one of those readings, just before the logon is read.
        public int At = -1;
        public Action<Scene, LogonGeneration> Then;
        public byte[] Body = Encoding.ASCII.GetBytes("{\"challenge\":\"" + Key + "\",\"guest\":\"guest\",\"host\":\"host\",\"operation\":"
            + "{\"approvalId\":null,\"context\":{\"delegatee\":\"work\",\"delegator\":{\"id\":\"owner\",\"kind\":\"human\"},\"recipient\":\"work\","
            + "\"request\":\"r\",\"useMode\":\"direct\"},\"parentId\":null,\"permissions\":[],\"redelegates\":false,\"ttl\":20},"
            + "\"purpose\":\"mitomein-hyperv-request-v1\"}");
        public int? Length;
        public string Extra = "", Trailing = ""; // Before and after the returned second nonce.
        // Without a nonce the guest sends zeros in place of the first, or nothing after the body.
        public bool First = true, Second = true;
        public int SignatureLength = 64;
        public int End, Console = 2; // End: 0 closes, 1 stalls, 2 resets.
        public long Deadline = Clock() + 40;
        public ushort Enabled = 2;
        public bool TokenRefused, Stopped, SignerFails;
        public readonly LogonAnswers FirstLogon = new LogonAnswers(), LaterLogon = new LogonAnswers(); // Console readings.

        public byte[] Request()
        {
            List<byte> all = new List<byte>(Encoding.ASCII.GetBytes(Header));
            all.AddRange(new byte[32]);
            for (int shift = 56; shift >= 0; shift -= 8) all.Add((byte)(Deadline >> shift));
            int length = Length ?? Body.Length;
            all.Add((byte)(length >> 8));
            all.Add((byte)length);
            all.AddRange(Body);
            all.AddRange(Encoding.ASCII.GetBytes(Extra));
            if (Second) all.AddRange(new byte[32]);
            all.AddRange(Encoding.ASCII.GetBytes(Trailing));
            return all.ToArray();
        }

        public void Connect()
        {
            byte[] request = Request();
            synthetic_reset(Peer.ToByteArray(), 34, request, request.Length, 7, End, 0, 4096, 0);
            synthetic_nonces(First ? Header.Length : -1, Second ? request.Length - Trailing.Length - 32 : -1);
        }
    }

    private static long Clock() { return (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / TimeSpan.TicksPerSecond; }

    private static byte[] Sent()
    {
        byte[] sent = new byte[65536];
        Array.Resize(ref sent, synthetic_sent(sent));
        return sent;
    }

    private static void Expect(string name, string expected, string actual)
    {
        bool ok = expected == actual;
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    private static void Prepare(Scene scene)
    {
        scene.Connect();
        fake_reset();
        fake_console(scene.Console);
        if (scene.TokenRefused) fake_open(0);
        scene.FirstLogon.Install(0);
        scene.LaterLogon.Install(1);
        Fake.Reset();
        Fake.Rows.Add(new Dictionary<string, object> {
            { "CreationClassName", "Msvm_ComputerSystem" }, { "Name", Vm.ToString("D").ToUpperInvariant() },
            { "EnabledState", scene.Enabled }, { "HealthState", (ushort)5 }, { "OperationalStatus", new ushort[] { 2 } },
        });
    }

    private static LogonGeneration Logons() { return new LogonGeneration(() => LogonGeneration.ReadConsole(new SecurityIdentifier(Human))); }

    private static bool Released()
    {
        return synthetic_open() == 0 && synthetic_startups() == 0 && synthetic_bad_calls() == 0 && fake_leaks() == 0 && Fake.OpenHandles == 0;
    }

    private static UseRequestWorker Worker(Scene scene, LogonGeneration logons, Func<int, string> run)
    {
        int runs = 0;
        return new UseRequestWorker(new GuestRuntimeRegistration("host", "guest", Vm, "work", Key), id =>
        {
            if (runs == scene.At) scene.Then(scene, logons);
            return run(runs++);
        }, logons, (window, binding, clock) =>
        {
            if (scene.SignerFails) throw new InvalidOperationException();
            binding.RequireCurrent(clock);
            byte[] signature = new byte[scene.SignatureLength];
            for (int i = 0; i < signature.Length; i++) signature[i] = (byte)'s';
            return signature;
        });
    }

    // The payload if exactly one complete response followed the two nonces.
    private static string Payload()
    {
        byte[] sent = Sent();
        int start = 64 + ResponseHeader.Length + 2;
        if (sent.Length < start + 64) return null;
        string payload = Encoding.ASCII.GetString(sent, start, sent.Length - start - 64);
        return Encoding.ASCII.GetString(sent, 64, sent.Length - 64)
            == ResponseHeader + (char)(payload.Length >> 8) + (char)(payload.Length & 127) + payload + new string('s', 64) ? payload : null;
    }

    // The result, how many nonces were sent, and whether everything was released.
    private static string Run(Scene scene)
    {
        Prepare(scene);
        string result;
        using (CancellationTokenSource stop = new CancellationTokenSource())
        {
            if (scene.Stopped) stop.CancelAfter(300);
            UseRequestWorker worker = Worker(scene, Logons(), i => scene.Runs[i]);
            try
            {
                using (UseRequestListener listener = new UseRequestListener(Vm, stop.Token))
                using (UseRequestConnection connection = listener.Accept())
                {
                    GuestRuntimeRefusal? refusal = worker.Answer(connection, null);
                    result = refusal == null ? "answered" : refusal.ToString();
                }
            }
            catch (OperationCanceledException) { result = "stopped"; }
            catch (RuntimeSignerException) { result = "signer"; }
        }
        int length = Sent().Length;
        bool clean = Released() && (result == "answered" ? Payload() != null : length % 32 == 0 && length <= 64);
        return result + " " + Math.Min(length / 32, 2) + (clean ? "" : " unclean");
    }

    private static void Case(string name, string expected, Action<Scene> change)
    {
        Scene scene = new Scene();
        change(scene);
        Expect(name, expected, Run(scene));
    }

    private static Action<Scene> When(int at, Action<Scene, LogonGeneration> then) { return s => { s.At = at; s.Then = then; }; }
    private static Action<Scene> Relogon(int at, Action<LogonAnswers> change)
    {
        return When(at, (s, logons) => { change(s.LaterLogon); s.LaterLogon.Install(1); });
    }

    // G itself: which changes keep it, and that a discarded one never comes back.
    private static void LogonChecks()
    {
        Scene scene = new Scene();
        Prepare(scene);
        LogonGeneration logons = Logons();
        string first = logons.Read();
        Expect("32 random bytes", "True", (first != null && GuestRuntimeRegistration.Base64Url32.IsMatch(first)).ToString());
        logons.SessionChanged(Lock, 2);
        scene.LaterLogon.Flags = 0;
        scene.LaterLogon.Install(1);
        Expect("locked", "True", (logons.Read() == first).ToString());
        logons.SessionChanged(Unlock, 2);
        logons.SessionChanged(Logoff, 3);
        Expect("unlocked, and another session ended", "True", (logons.Read() == first).ToString());

        HashSet<string> seen = new HashSet<string> { first };
        Action<string, Action> discards = (name, change) =>
        {
            change();
            string next = logons.Read();
            Expect(name, "True", (next != null && seen.Add(next)).ToString());
        };
        discards("logoff", () => logons.SessionChanged(Logoff, 2));
        discards("disconnect", () => logons.SessionChanged(Disconnect, 2));
        discards("unattributed change", () => logons.SessionUnknown());
        // No notification: the reading alone must find it, and the same values must not restore it.
        discards("unreadable once", () =>
        {
            fake_open(0);
            Expect("unreadable", "", logons.Read() ?? "");
            fake_open(1);
        });
        discards("replaced without a notification", () =>
        {
            scene.LaterLogon.Luid++;
            scene.LaterLogon.Install(1);
            Expect("replaced", "", logons.Read() ?? "");
        });
        logons.Close();
        Expect("closed", "", logons.Read() ?? "");

        // A change that arrives while Windows is being read must not be lost.
        WindowsLogon logon = LogonGeneration.ReadConsole(new SecurityIdentifier(Human));
        Action during = () => { };
        logons = new LogonGeneration(() => { during(); return logon; });
        during = () => logons.SessionChanged(Logoff, 2);
        Expect("logoff during the first readings", "", logons.Read() ?? "");
        during = () => { };
        Expect("named afterwards", "True", (logons.Read() != null).ToString());
        during = () => logons.SessionChanged(Logoff, 2);
        Expect("logoff during a later reading", "", logons.Read() ?? "");
        during = () => logons.Close();
        Expect("stop during a reading", "", logons.Read() ?? "");
    }

    private static string Wait(Func<bool> done)
    {
        for (int i = 0; i < 500 && !done(); i++) Thread.Sleep(10);
        return done() ? "done" : "timeout";
    }

    // The whole service: SCM, provider check, several requests, session changes and the stop.
    private static void ServiceChecks()
    {
        Scene scene = new Scene();
        Func<Action, string> drive = during =>
        {
            Prepare(scene);
            scm_reset(new uint[] { 0, 0, 1, 4, 0, 0, 0, 0 }); // A healthy provider; stopped by scm_stop only.
            LogonGeneration logons = Logons();
            Thread test = new Thread(() => during());
            test.Start();
            UseServiceHost.Dispatch(() => StopCode.None, Worker(scene, logons, i => "run-1").Run, logons, scm_abandon,
                TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
            test.Join();
            return Marshal.PtrToStringAnsi(scm_events()).Trim() + (Released() ? "" : " unclean") + (logons.Read() == null ? "" : " open");
        };
        const string Started = "starting running:sessions open read free ";
        Func<string> answer = () =>
        {
            Wait(() => Payload() != null && (synthetic_open() & 2) == 0);
            string payload = Payload();
            return payload == null ? "none" : payload.Split(',')[6];
        };
        List<string> logins = new List<string>();
        string events = drive(() =>
        {
            logins.Add(answer());
            scm_session(Lock, 2);
            synthetic_reconnect();
            logins.Add(answer());
            scm_session(Logoff, 2);
            scm_session(Logon, 2);
            synthetic_reconnect();
            logins.Add(answer());
            scm_stop();
        });
        Expect("serves until stopped", Started + "stopping stopped:0:00000000", events);
        Expect("same login across a lock, another after a logoff", "True True True",
            (logins[0] != "none" && logins[2] != "none") + " " + (logins[0] == logins[1]) + " " + (logins[0] != logins[2]));

        scene.Body = Encoding.ASCII.GetBytes("{}");
        string later = null;
        events = drive(() =>
        {
            Wait(() => synthetic_accepts() == 1 && (synthetic_open() & 2) == 0);
            Scene valid = new Scene();
            valid.Connect(); // The listener stays; only the next request differs.
            later = answer();
            scm_stop();
        });
        Expect("a refused request does not end the service", "True", (later != "none").ToString());

        scene = new Scene { SignerFails = true };
        Expect("key failure ends the service", Started + "stopping stopped:1066:e0980043", drive(() => { }));
        scene = new Scene();
        Expect("port in use", Started + "stopping stopped:1066:e0980042", drive(synthetic_refuse_bind));
    }

    private static void SettingsChecks()
    {
        string valid = "host\nguest\n" + Vm + "\nwork\n" + Key + "\n" + Human + "\n" + new string('0', 64) + "\n";
        UseSettings read = UseSettings.Parse(valid);
        Expect("settings", "guest " + Vm + " " + Human, read.Registration.GuestRegistrationId + " " + read.Registration.VmId + " " + read.Human);
        foreach (string text in new[] { "", valid + "\n", valid + "x\n", valid.TrimEnd('\n'), valid.Replace("\n", "\r\n"), valid.Replace("guest", ""),
            valid.Replace("work", "wo rk"), valid.Replace(Human, "S-1"), valid.Replace(Vm.ToString(), Vm.ToString("N")), valid.Replace("0000\n", "000G\n") })
        {
            string result = "accepted";
            try { UseSettings.Parse(text); } catch (Exception) { result = "refused"; }
            Expect("altered settings", "refused", result);
        }
    }

    // A VM whose uptime counts from its last start. Readings take arbitrary time within the limit.
    private sealed class SyntheticVm
    {
        public readonly Random Random;
        public double Now = 1e7, Start, Width = RunContinuity.MaximumWidth;
        public double? RestartAt; // Between two readings, or during one.
        public bool Fails;
        public SyntheticVm(int seed) { Random = new Random(seed); }

        // Extremes are as likely as everything between them.
        public double Any(double limit)
        {
            int choice = Random.Next(4);
            return choice == 0 ? 0 : choice == 1 ? limit : Random.NextDouble() * limit;
        }

        public RunSample Read()
        {
            if (Fails) throw new InvalidOperationException("Synthetic lookup failure.");
            double before = Now, sampled = before + Any(Width), after = sampled + Any(before + Width - sampled);
            if (RestartAt <= sampled) Start = RestartAt.Value;
            Now = after;
            return new RunSample(before, after, Math.Floor(sampled - Start));
        }
    }

    private static string Refusal(Action action)
    {
        try { action(); return "None"; }
        catch (RunRefusedException refused) { return refused.Refusal.ToString(); }
        catch (InvalidOperationException) { return "Failed"; }
    }

    private static void RunChecks()
    {
        int lost = 0, missed = 0, revived = 0;
        for (int seed = 0; seed < 20000; seed++)
        {
            SyntheticVm vm = new SyntheticVm(seed);
            // Little more uptime than required is the hardest case for finding a restart.
            vm.Start = vm.Now - 2 * RunContinuity.MaximumWidth - 5 - vm.Any(50);
            RunContinuity run = new RunContinuity(vm.Read);
            string name = run.Confirm();
            for (int i = 0; i < 5; i++)
            {
                vm.Now += vm.Any(900);
                if (Refusal(() => { if (run.Confirm() != name) lost++; }) != "None") lost++;
            }
            double originalStart = vm.Start;
            vm.RestartAt = vm.Now + vm.Any(900);
            vm.Now = vm.RestartAt.Value;
            if (Refusal(() => run.Confirm()) != "Shifted") missed++;
            vm.RestartAt = null;
            vm.Start = originalStart; // Fitting values again must not bring the run back.
            if (Refusal(() => run.Confirm()) != "Ended") revived++;
        }
        Expect("an uninterrupted run keeps its name", "0", lost.ToString());
        Expect("every restart ends the run", "0", missed.ToString());
        Expect("an ended run stays ended", "0", revived.ToString());

        // Restart right after the first reading, with uptimes around the required minimum.
        int early = 0;
        missed = 0;
        for (int seed = 0; seed < 20000; seed++)
        {
            SyntheticVm vm = new SyntheticVm(seed);
            vm.Start = vm.Now - vm.Any(2 * RunContinuity.MaximumWidth + 10);
            RunContinuity run = null;
            if (Refusal(() => run = new RunContinuity(vm.Read)) == "Early") { early++; continue; }
            vm.RestartAt = vm.Now;
            if (Refusal(() => run.Confirm()) != "Shifted") missed++;
        }
        Expect("a restart after an accepted first reading", "0", missed.ToString());
        Expect("too little uptime is refused", "True", (early > 0 && early < 20000).ToString());

        Action<string, string, Action<SyntheticVm>> after = (name, expected, change) =>
        {
            SyntheticVm vm = new SyntheticVm(1) { Width = 20, Start = 0 };
            RunContinuity run = new RunContinuity(vm.Read);
            change(vm);
            string first = Refusal(() => run.Confirm());
            vm.Fails = false;
            Expect(name, expected + " Ended", first + " " + Refusal(() => run.Confirm()));
        };
        after("unknown state", "Failed", vm => vm.Fails = true);
        after("unwatched interval", "Gap", vm => vm.Now += RunContinuity.MaximumGap + 1);
        after("pause", "Shifted", vm => { vm.Now += 200; vm.Start += 200; });
        after("uptime ahead of the host clock", "Shifted", vm => vm.Start -= 200);

        SyntheticVm other = new SyntheticVm(2);
        Expect("each observation has its own name", "True",
            (new RunContinuity(other.Read).Confirm() != new RunContinuity(other.Read).Confirm()).ToString());
    }

    // One listener serves connections in turn, each with nonces of its own.
    private static void ReuseChecks()
    {
        Scene scene = new Scene();
        scene.Connect();
        HashSet<string> nonces = new HashSet<string>();
        using (UseRequestListener listener = new UseRequestListener(Vm, CancellationToken.None))
        {
            for (int i = 0; i < 2; i++)
            {
                if (i > 0) synthetic_reconnect();
                using (UseRequestConnection connection = listener.Accept())
                {
                    connection.Receive();
                    connection.Confirm();
                }
                byte[] sent = Sent();
                nonces.Add(Convert.ToBase64String(sent, 0, 32));
                nonces.Add(Convert.ToBase64String(sent, 32, 32));
            }
        }
        Expect("one listener, two connections, four nonces", "1 4", synthetic_listens() + " " + nonces.Count);
    }

    public static int Main()
    {
        Expect("request is answered", "answered 2", Run(new Scene()));
        string[] fields = (Payload() ?? "").Split(',');
        Expect("payload names the VM, its run, a login and the workload", "True", (fields.Length == 11 && fields[4] == "\"" + Vm + "\""
            && fields[5] == "\"run-1\"" && GuestRuntimeRegistration.Base64Url32.IsMatch(fields[6].Trim('"')) && fields[7] == "\"work\"").ToString());
        byte[] service = new byte[16];
        synthetic_service(service);
        Expect("port 50116", "0000c3c4-facb-11e6-bd58-64006a7986d3", new Guid(service).ToString());

        // Refused before the guest gets a nonce to answer.
        Case("another VM", "stopped 0", s => { s.Peer = Guid.NewGuid(); s.Stopped = true; });
        Case("unknown generation", "Generation 0", s => s.Runs[0] = null);
        Case("VM ID as generation", "Generation 0", s => s.Runs[0] = Vm.ToString());

        Case("nobody at the console", "Login 0", s => s.Console = -1);
        Case("console token refused", "Login 0", s => s.TokenRefused = true);
        Case("another person", "Login 0", s => s.FirstLogon.Sid = s.LaterLogon.Sid = "S-1-5-21-1-2-3-1002");
        Case("disconnected session", "Login 0", s => s.FirstLogon.State = s.LaterLogon.State = 4);
        Case("token of another session", "Login 0", s => s.FirstLogon.TokenSession = s.LaterLogon.TokenSession = 3);
        Case("two logons in the first readings", "Login 0", s => s.LaterLogon.Luid++);

        Case("registration frame", "Reception 1", s => s.Header = "mitomein-hyperv-guest-registration-request-v1\n");
        Case("earlier frame", "Reception 1", s => s.Header = UseHeader.Replace("v2", "v1"));
        Case("nonce not returned", "Reception 1", s => s.First = false);
        Case("empty body", "Reception 1", s => s.Length = 0);
        Case("body over the limit", "Reception 1", s => { s.Body = new byte[16385]; });
        Case("cut off", "Reception 1", s => { s.Length = s.Body.Length + 1; s.Second = false; });
        Case("reset", "Reception 1", s => { s.Length = s.Body.Length + 1; s.Second = false; s.End = 2; });
        Case("stopped while receiving", "Reception 1", s => { s.Length = s.Body.Length + 1; s.Second = false; s.End = 1; s.Stopped = true; });
        Case("not a request", "Request 1", s => s.Body = Encoding.ASCII.GetBytes("{}"));
        Case("request expired", "Clock 1", s => s.Deadline = 1);
        Case("VM not running", "Inventory 1", s => s.Enabled = 3);
        Case("VM restarted", "Generation 1", s => s.Runs[1] = "run-2");
        Case("VM restarted before signing", "Generation 1", s => s.Runs[2] = "run-2");

        Case("another person afterwards", "Login 1", Relogon(1, l => l.Sid = "S-1-5-21-1-2-3-1002"));
        Case("logged on again", "Login 1", Relogon(1, l => l.Luid++));
        Case("logon time differs", "Login 1", Relogon(1, l => l.LogonTime++));
        Case("signed out before signing", "Login 1", Relogon(2, l => l.State = 4));
        Case("logoff notified before signing", "Login 1", When(2, (s, logons) => logons.SessionChanged(Logoff, 2)));
        Case("locked meanwhile", "answered 2", Relogon(1, l => l.Flags = 0));
        Case("key failure", "signer 1", s => s.SignerFails = true);

        // Refused after signing: the signature exists but does not leave the host.
        Case("ended before the second nonce", "Response 2", s => s.Second = false);
        Case("bytes after the body", "Response 2", s => s.Extra = "x");
        Case("bytes after the second nonce", "Response 2", s => s.Trailing = "x");
        Case("direction left open", "Response 2", s => { s.End = 1; s.Stopped = true; });
        Case("reset after the second nonce", "Response 2", s => s.End = 2);
        Case("VM restarted while signing", "Generation 2", s => s.Runs[3] = "run-2");
        Case("logged on again while signing", "Login 2", Relogon(3, l => l.Luid++));
        Case("logoff notified while signing", "Login 2", When(3, (s, logons) => logons.SessionChanged(Logoff, 2)));
        Case("stopped while signing", "Login 2", When(3, (s, logons) => logons.Close()));
        Case("signature of another size", "Response 2", s => s.SignatureLength = 63);

        LogonChecks();
        SettingsChecks();
        ServiceChecks();
        ReuseChecks();
        RunChecks();

        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
