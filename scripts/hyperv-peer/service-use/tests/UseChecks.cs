using System;
using System.Collections.Generic;
using System.IO;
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

    private const string Human = "S-1-5-21-1-2-3-1001", UseHeader = "mitomein-hyperv-guest-use-request-v1\n";
    private static readonly Guid Vm = new Guid("0a1b2c3d-1111-2222-3333-444455556666");
    private static readonly string Key = new string('A', 43);
    private static int failures;

    // One attempt. The defaults describe a request that is bound.
    private sealed class Scene
    {
        public Guid Peer = Vm;
        public string Header = UseHeader, Generation = "run-1", LaterGeneration = "run-1", LastGeneration = "run-1";
        public byte[] Body = Encoding.ASCII.GetBytes("{\"challenge\":\"" + Key + "\",\"guest\":\"guest\",\"host\":\"host\",\"operation\":"
            + "{\"approvalId\":null,\"context\":{\"delegatee\":\"work\",\"delegator\":{\"id\":\"owner\",\"kind\":\"human\"},\"recipient\":\"work\","
            + "\"request\":\"r\",\"useMode\":\"direct\"},\"parentId\":null,\"permissions\":[],\"redelegates\":false,\"ttl\":20},"
            + "\"purpose\":\"mitomein-hyperv-request-v1\"}");
        public int? Length;
        public string Extra = "";
        public int End, Console = 2; // End: 0 closes, 1 stalls, 2 resets.
        public long Deadline = (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / TimeSpan.TicksPerSecond + 40;
        public ushort Enabled = 2;
        public bool Dedicated = true, BindRefused, TokenRefused, Stopped;
        public readonly LogonAnswers Before = new LogonAnswers(), After = new LogonAnswers();

        public byte[] Request()
        {
            List<byte> all = new List<byte>(Encoding.ASCII.GetBytes(Header));
            for (int shift = 56; shift >= 0; shift -= 8) all.Add((byte)(Deadline >> shift));
            int length = Length ?? Body.Length;
            all.Add((byte)(length >> 8));
            all.Add((byte)length);
            all.AddRange(Body);
            all.AddRange(Encoding.ASCII.GetBytes(Extra));
            return all.ToArray();
        }
    }

    private static void Expect(string name, string expected, string actual)
    {
        bool ok = expected == actual;
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    // The result, how many listeners were opened, and whether everything was released and nothing sent.
    private static string Run(Scene scene, out UseRequestAttempt attempt, out string payload)
    {
        byte[] request = scene.Request();
        synthetic_reset(scene.Peer.ToByteArray(), 34, request, request.Length, 7, scene.End, 0, 4096, 0);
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
        int reads = 0;
        attempt = new UseRequestAttempt(new GuestRuntimeRegistration("host", "guest", Vm, "work", Key), new SecurityIdentifier(Human),
            id => new[] { scene.Generation, scene.LaterGeneration, scene.LastGeneration }[reads++]);
        payload = null;
        string result;
        using (CancellationTokenSource stop = new CancellationTokenSource())
        {
            if (scene.Stopped) stop.CancelAfter(300);
            try { payload = Encoding.ASCII.GetString(attempt.Run(stop.Token).GetPayload()); result = "bound"; }
            catch (UseRefusedException refused) { result = refused.Refusal.ToString(); }
            catch (GuestRuntimeRefusedException refused) { result = refused.Refusal.ToString(); }
        }
        bool clean = synthetic_open() == 0 && synthetic_startups() == 0 && synthetic_bad_calls() == 0
            && synthetic_sent(new byte[65536]) == 0 && fake_leaks() == 0 && Fake.OpenHandles == 0;
        return result + " " + synthetic_listens() + (clean ? "" : " unclean");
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

    public static int Main()
    {
        UseRequestAttempt attempt;
        string payload;
        Expect("request is bound", "bound 1", Run(new Scene(), out attempt, out payload));
        Expect("payload names the VM and its run", "True", (payload != null && payload.Contains("\"" + Vm + "\",\"run-1\",\"work\"")).ToString());
        byte[] service = new byte[16];
        synthetic_service(service);
        Expect("port 50116", "0000c3c4-facb-11e6-bd58-64006a7986d3", new Guid(service).ToString());
        try { attempt.Run(CancellationToken.None); Expect("second run", "Spent", "bound"); }
        catch (UseRefusedException refused) { Expect("second run", "Spent", refused.Refusal.ToString()); }

        // Refused before a listener exists, so no guest input is read.
        Case("not the dedicated service", "Identity 0", s => s.Dedicated = false);
        Case("unknown generation", "Generation 0", s => s.Generation = null);
        Case("VM ID as generation", "Generation 0", s => s.Generation = Vm.ToString());
        Case("nobody at the console", "Logon 0", s => s.Console = -1);
        Case("console token refused", "Logon 0", s => s.TokenRefused = true);
        Case("another person", "Logon 0", s => s.Before.Sid = "S-1-5-21-1-2-3-1002");
        Case("disconnected session", "Logon 0", s => s.Before.State = 4);
        Case("token of another session", "Logon 0", s => s.Before.TokenSession = 3);

        Case("another VM", "Reception 1", s => s.Peer = Guid.NewGuid());
        Case("registration frame", "Reception 1", s => s.Header = "mitomein-hyperv-guest-registration-request-v1\n");
        Case("empty body", "Reception 1", s => s.Length = 0);
        Case("body over the limit", "Reception 1", s => { s.Body = new byte[16385]; });
        Case("cut off", "Reception 1", s => s.Length = s.Body.Length + 1);
        Case("bytes after the body", "Reception 1", s => s.Extra = "x");
        Case("reset", "Reception 1", s => { s.Length = s.Body.Length + 1; s.End = 2; });
        Case("stopped while receiving", "Reception 1", s => { s.End = 1; s.Stopped = true; });
        Case("port in use", "Reception 0", s => s.BindRefused = true);
        Case("not a request", "Request 1", s => s.Body = Encoding.ASCII.GetBytes("{}"));
        Case("request expired", "Clock 1", s => s.Deadline = 1);
        Case("VM not running", "Inventory 1", s => s.Enabled = 3);
        Case("VM restarted", "Generation 1", s => s.LaterGeneration = "run-2");
        Case("VM restarted after binding", "Generation 1", s => s.LastGeneration = "run-2");

        Case("another person afterwards", "Logon 1", s => s.After.Sid = "S-1-5-21-1-2-3-1002");
        Case("logged on again", "LogonChanged 1", s => s.After.Luid++);
        Case("logon time differs", "LogonChanged 1", s => s.After.LogonTime++);
        Case("signed out afterwards", "Logon 1", s => s.After.State = 4);
        Case("locked meanwhile", "bound 1", s => s.After.Flags = 0);

        RunChecks();

        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
