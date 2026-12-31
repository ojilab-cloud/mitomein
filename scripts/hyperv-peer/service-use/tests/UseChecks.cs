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
    [DllImport("Ws2_32.dll")] private static extern int synthetic_startups();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_open();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_bad_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_sent(byte[] output);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_service(byte[] output);
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_open(int ok);
    [DllImport("fake")] private static extern void fake_console(int session);
    [DllImport("fake")] private static extern int fake_leaks();

    private const string Human = "S-1-5-21-1-2-3-1001", UseHeader = "mitomein-hyperv-guest-use-request-v2\n",
        ResponseHeader = "mitomein-hyperv-guest-use-response-v2\n";
    private static readonly Guid Vm = new Guid("0a1b2c3d-1111-2222-3333-444455556666");
    private static readonly string Key = new string('A', 43), Login = new string('B', 42) + "A", OtherLogin = new string('C', 42) + "A";
    private static int failures;

    // One attempt. The defaults describe a request that is answered.
    private sealed class Scene
    {
        public Guid Peer = Vm;
        public string Header = UseHeader;
        // Read before and after reception, before signing and after the second nonce came back.
        public readonly string[] Runs = { "run-1", "run-1", "run-1", "run-1" }, Logins = { Login, Login, Login, Login };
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
        public bool Dedicated = true, BindRefused, TokenRefused, Stopped;
        public readonly LogonAnswers Before = new LogonAnswers(), After = new LogonAnswers();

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

    // The result, how many listeners were opened, how many nonces were sent, and whether everything
    // was released. Anything sent after the nonces must be the complete response.
    private static string Run(Scene scene, out UseRequestAttempt attempt, out string payload)
    {
        scene.Connect();
        if (scene.BindRefused) synthetic_refuse_bind();
        fake_reset();
        fake_console(scene.Console);
        if (scene.TokenRefused) fake_open(0);
        scene.Before.Install(0);
        scene.After.Install(1);
        Fake.Reset();
        Fake.Rows.Add(new Dictionary<string, object> {
            { "CreationClassName", "Msvm_ComputerSystem" }, { "Name", Vm.ToString("D").ToUpperInvariant() },
            { "EnabledState", scene.Enabled }, { "HealthState", (ushort)5 }, { "OperationalStatus", new ushort[] { 2 } },
        });
        UseServiceIdentity.Dedicated = scene.Dedicated;
        int runs = 0, logins = 0;
        string signed = null;
        attempt = new UseRequestAttempt(new GuestRuntimeRegistration("host", "guest", Vm, "work", Key), new SecurityIdentifier(Human),
            id => scene.Runs[runs++], () => scene.Logins[logins++]);
        payload = null;
        string result;
        using (CancellationTokenSource stop = new CancellationTokenSource())
        {
            if (scene.Stopped) stop.CancelAfter(300);
            try
            {
                attempt.Run(binding =>
                {
                    binding.RequireCurrent(Clock);
                    signed = Encoding.ASCII.GetString(binding.GetPayload());
                    byte[] signature = new byte[scene.SignatureLength];
                    for (int i = 0; i < signature.Length; i++) signature[i] = (byte)'s';
                    return signature;
                }, stop.Token);
                result = "answered";
                payload = signed;
            }
            catch (UseRefusedException refused) { result = refused.Refusal.ToString(); }
            catch (GuestRuntimeRefusedException refused) { result = refused.Refusal.ToString(); }
        }
        byte[] sent = Sent();
        bool clean = synthetic_open() == 0 && synthetic_startups() == 0 && synthetic_bad_calls() == 0
            && fake_leaks() == 0 && Fake.OpenHandles == 0;
        if (payload != null) clean &= Encoding.ASCII.GetString(sent, 64, sent.Length - 64)
            == ResponseHeader + (char)(payload.Length >> 8) + (char)(payload.Length & 127) + payload + new string('s', 64);
        else clean &= sent.Length % 32 == 0 && sent.Length <= 64;
        return result + " " + synthetic_listens() + " " + Math.Min(sent.Length / 32, 2) + (clean ? "" : " unclean");
    }

    private static void Case(string name, string expected, Action<Scene> change)
    {
        Scene scene = new Scene();
        change(scene);
        UseRequestAttempt attempt;
        string payload;
        Expect(name, expected, Run(scene, out attempt, out payload));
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
        UseRequestAttempt attempt;
        string payload;
        Expect("request is answered", "answered 1 2", Run(new Scene(), out attempt, out payload));
        Expect("payload names the VM, its run and the login", "True",
            (payload != null && payload.Contains("\"" + Vm + "\",\"run-1\",\"" + Login + "\",\"work\"")).ToString());
        byte[] service = new byte[16];
        synthetic_service(service);
        Expect("port 50116", "0000c3c4-facb-11e6-bd58-64006a7986d3", new Guid(service).ToString());
        try { attempt.Run(binding => null, CancellationToken.None); Expect("second run", "Spent", "answered"); }
        catch (UseRefusedException refused) { Expect("second run", "Spent", refused.Refusal.ToString()); }

        // Refused before a listener exists, so no guest is contacted.
        Case("not the dedicated service", "Identity 0 0", s => s.Dedicated = false);
        Case("nobody at the console", "Logon 0 0", s => s.Console = -1);
        Case("console token refused", "Logon 0 0", s => s.TokenRefused = true);
        Case("another person", "Logon 0 0", s => s.Before.Sid = "S-1-5-21-1-2-3-1002");
        Case("disconnected session", "Logon 0 0", s => s.Before.State = 4);
        Case("token of another session", "Logon 0 0", s => s.Before.TokenSession = 3);

        // Refused before the guest gets a nonce to answer.
        Case("another VM", "Reception 1 0", s => { s.Peer = Guid.NewGuid(); s.Stopped = true; });
        Case("port in use", "Reception 0 0", s => s.BindRefused = true);
        Case("unknown generation", "Generation 1 0", s => s.Runs[0] = null);
        Case("VM ID as generation", "Generation 1 0", s => s.Runs[0] = Vm.ToString());
        Case("unknown login", "Login 1 0", s => s.Logins[0] = null);
        Case("login name that is not 32 bytes", "Login 1 0", s => s.Logins[0] = "login");

        Case("registration frame", "Reception 1 1", s => s.Header = "mitomein-hyperv-guest-registration-request-v1\n");
        Case("earlier frame", "Reception 1 1", s => s.Header = UseHeader.Replace("v2", "v1"));
        Case("nonce not returned", "Reception 1 1", s => s.First = false);
        Case("empty body", "Reception 1 1", s => s.Length = 0);
        Case("body over the limit", "Reception 1 1", s => { s.Body = new byte[16385]; });
        Case("cut off", "Reception 1 1", s => { s.Length = s.Body.Length + 1; s.Second = false; });
        Case("reset", "Reception 1 1", s => { s.Length = s.Body.Length + 1; s.Second = false; s.End = 2; });
        Case("stopped while receiving", "Reception 1 1", s => { s.Length = s.Body.Length + 1; s.Second = false; s.End = 1; s.Stopped = true; });
        Case("not a request", "Request 1 1", s => s.Body = Encoding.ASCII.GetBytes("{}"));
        Case("request expired", "Clock 1 1", s => s.Deadline = 1);
        Case("VM not running", "Inventory 1 1", s => s.Enabled = 3);
        Case("VM restarted", "Generation 1 1", s => s.Runs[1] = "run-2");
        Case("VM restarted before signing", "Generation 1 1", s => s.Runs[2] = "run-2");
        Case("login ended", "Login 1 1", s => s.Logins[1] = null);
        Case("login replaced before signing", "Login 1 1", s => s.Logins[2] = OtherLogin);

        Case("another person afterwards", "Logon 1 1", s => s.After.Sid = "S-1-5-21-1-2-3-1002");
        Case("logged on again", "LogonChanged 1 1", s => s.After.Luid++);
        Case("logon time differs", "LogonChanged 1 1", s => s.After.LogonTime++);
        Case("signed out afterwards", "Logon 1 1", s => s.After.State = 4);
        Case("locked meanwhile", "answered 1 2", s => s.After.Flags = 0);

        // Refused after signing: the signature exists but does not leave the host.
        Case("ended before the second nonce", "Response 1 2", s => s.Second = false);
        Case("bytes after the body", "Response 1 2", s => s.Extra = "x");
        Case("bytes after the second nonce", "Response 1 2", s => s.Trailing = "x");
        Case("direction left open", "Response 1 2", s => { s.End = 1; s.Stopped = true; });
        Case("reset after the second nonce", "Response 1 2", s => s.End = 2);
        Case("VM restarted while signing", "Generation 1 2", s => s.Runs[3] = "run-2");
        Case("login ended while signing", "Login 1 2", s => s.Logins[3] = null);
        Case("signature of another size", "Response 1 2", s => s.SignatureLength = 63);

        ReuseChecks();
        RunChecks();

        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
