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
        public string Header = UseHeader, Generation = "run-1", LaterGeneration = "run-1";
        public byte[] Body = Encoding.ASCII.GetBytes("{\"challenge\":\"" + Key + "\",\"guest\":\"guest\",\"host\":\"host\",\"operation\":"
            + "{\"approvalId\":null,\"context\":{\"delegatee\":\"work\",\"delegator\":{\"id\":\"owner\",\"kind\":\"human\"},\"recipient\":\"work\","
            + "\"request\":\"r\",\"useMode\":\"direct\"},\"parentId\":null,\"permissions\":[],\"redelegates\":false,\"ttl\":20},"
            + "\"purpose\":\"mitomein-hyperv-request-trial-v1\"}");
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
            id => reads++ == 0 ? scene.Generation : scene.LaterGeneration);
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

        Case("another person afterwards", "Logon 1", s => s.After.Sid = "S-1-5-21-1-2-3-1002");
        Case("logged on again", "LogonChanged 1", s => s.After.Luid++);
        Case("logon time differs", "LogonChanged 1", s => s.After.LogonTime++);
        Case("signed out afterwards", "Logon 1", s => s.After.State = 4);
        Case("locked meanwhile", "bound 1", s => s.After.Flags = 0);

        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
