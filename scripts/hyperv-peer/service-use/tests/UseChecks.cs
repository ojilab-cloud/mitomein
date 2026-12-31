using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

// Offline checks of the joined use-time path against in-memory Winsock, logon and SCM stand-ins.
// Nothing here is evidence about Windows or a real VM.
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

    // Received: before the logon is read again. Signing: before the last check ahead of the signature.
    // Signed: after the signature, before the second nonce.
    private enum Point { Never, Received, Signing, Signed }

    // One attempt. The defaults describe a request that is answered.
    private sealed class Scene
    {
        public Guid Peer = Vm;
        public string Header = UseHeader;
        // What happens to the logon, and when.
        public Point At;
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
    }

    private static LogonGeneration Logons(Scene scene)
    {
        int readings = 0;
        LogonGeneration logons = null;
        // The confirmation takes three readings and the start of a request one, so the fifth is
        // the first one after reception.
        return logons = new LogonGeneration(() =>
        {
            if (++readings == 5 && scene.At == Point.Received) scene.Then(scene, logons);
            return LogonGeneration.ReadConsole(new SecurityIdentifier(Human));
        }, Clock);
    }

    private static uint Confirmed(WindowsLogon logon) { return StopCode.None; }

    private static bool Released()
    {
        return synthetic_open() == 0 && synthetic_startups() == 0 && synthetic_bad_calls() == 0 && fake_leaks() == 0;
    }

    private static UseRequestWorker Worker(Scene scene, LogonGeneration logons)
    {
        return new UseRequestWorker(new GuestRuntimeRegistration("host", "guest", Vm, "work", Key), logons, (window, binding, clock) =>
        {
            if (scene.SignerFails) throw new InvalidOperationException();
            if (scene.At == Point.Signing) scene.Then(scene, logons);
            binding.RequireCurrent(clock);
            byte[] signature = new byte[scene.SignatureLength];
            for (int i = 0; i < signature.Length; i++) signature[i] = (byte)'s';
            if (scene.At == Point.Signed) scene.Then(scene, logons);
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
            LogonGeneration logons = Logons(scene);
            logons.Confirm(Confirmed);
            UseRequestWorker worker = Worker(scene, logons);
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

    private static Action<Scene> When(Point at, Action<Scene, LogonGeneration> then) { return s => { s.At = at; s.Then = then; }; }
    private static Action<Scene> Relogon(Point at, Action<LogonAnswers> change)
    {
        return When(at, (s, logons) => { change(s.LaterLogon); s.LaterLogon.Install(1); });
    }

    // G itself: only a confirmation names a logon, which changes keep it, and that a discarded
    // one never comes back.
    private static void LogonChecks()
    {
        Scene scene = new Scene();
        Prepare(scene);
        long unix = 1000;
        TimeSpan elapsed = TimeSpan.Zero;
        LogonGeneration logons = new LogonGeneration(() => LogonGeneration.ReadConsole(new SecurityIdentifier(Human)), () => unix, () => elapsed);
        Func<string> name = () => { VerifiedLogin login = logons.Read(); return login == null ? "" : login.Generation; };
        Func<Func<WindowsLogon, uint>, string> confirm = ask => logons.Confirm(ask).ToString("x8");
        Action<LogonAnswers> later = answers => answers.Install(1);
        Expect("not asked", "", name());
        Expect("confirmed", "00000000", confirm(logon => { unix += 300; return StopCode.None; }));
        string first = name();
        Expect("32 random bytes", "True", GuestRuntimeRegistration.Base64Url32.IsMatch(first).ToString());
        Expect("verified when the question began", "1000", logons.Read().VerifiedAt.ToString());
        logons.SessionChanged(Lock, 2);
        scene.LaterLogon.Flags = 0;
        later(scene.LaterLogon);
        Expect("locked", "True", (name() == first).ToString());
        Expect("locked before asking", "e0980044 ", confirm(Confirmed) + " " + name());
        scene.LaterLogon.Flags = 1;
        later(scene.LaterLogon);

        HashSet<string> seen = new HashSet<string> { first };
        Action<string, Action> discards = (what, change) =>
        {
            Expect(what + ": asked", "00000000 True", confirm(Confirmed) + " " + seen.Add(name()));
            change();
            Expect(what, " ", name() + " " + name());
        };
        discards("logoff", () => logons.SessionChanged(Logoff, 2));
        discards("disconnect", () => logons.SessionChanged(Disconnect, 2));
        discards("unattributed change", () => logons.SessionUnknown());
        // No notification: the reading alone must find it, and the same values must not restore it.
        discards("unreadable once", () => { fake_open(0); name(); fake_open(1); });
        discards("replaced without a notification", () =>
        {
            scene.LaterLogon.Luid++;
            later(scene.LaterLogon);
            name();
            scene.LaterLogon.Luid--;
            later(scene.LaterLogon);
        });
        // The host clock does not matter here: it may have been set back.
        discards("24 hours", () => { elapsed += TimeSpan.FromHours(24); name(); elapsed -= TimeSpan.FromHours(24); });
        confirm(Confirmed);
        elapsed += TimeSpan.FromHours(24) - TimeSpan.FromSeconds(1);
        logons.SessionChanged(Unlock, 2);
        logons.SessionChanged(Logoff, 3);
        Expect("almost 24 hours, and another session ended", "True", (name() != "").ToString());

        // An unsuccessful question also ends the earlier verification.
        Expect("declined", "e0980121 ", confirm(logon => UseStopCode.UserNotConfirmed | 0x21) + " " + name());
        Expect("logoff while asking", "e0980046 ", confirm(logon => { logons.SessionChanged(Logoff, 2); return StopCode.None; }) + " " + name());
        Expect("locked at the end", "e0980046 ", confirm(logon =>
        {
            scene.LaterLogon.Flags = 0;
            later(scene.LaterLogon);
            return StopCode.None;
        }) + " " + name());
        scene.LaterLogon.Flags = 1;
        later(scene.LaterLogon);
        Expect("logged on again while asking", "e0980046 ", confirm(logon =>
        {
            scene.LaterLogon.Luid++;
            later(scene.LaterLogon);
            return StopCode.None;
        }) + " " + name());
        confirm(Confirmed);
        logons.Close();
        Expect("closed", " e0980046 ", name() + " " + confirm(Confirmed) + " " + name());

        // A change that arrives while Windows is being read must not be lost.
        WindowsLogon held = LogonGeneration.ReadConsole(new SecurityIdentifier(Human));
        Action during = () => { };
        logons = new LogonGeneration(() => { during(); return held; }, Clock);
        confirm(Confirmed);
        during = () => logons.SessionChanged(Logoff, 2);
        Expect("logoff during a reading", "", name());
        during = () => { };
        confirm(Confirmed);
        during = () => logons.Close();
        Expect("stop during a reading", "", name());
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
        Func<WindowsLogon, CancellationToken, uint> ask = (logon, stop) => StopCode.None;
        Func<Action, string> drive = during =>
        {
            Prepare(scene);
            scm_reset(new uint[] { 0, 0, 1, 4, 0, 0, 0, 0 }); // A healthy provider; stopped by scm_stop only.
            LogonGeneration logons = Logons(scene);
            Thread test = new Thread(() => during());
            test.Start();
            UseRequestWorker worker = Worker(scene, logons);
            UseServiceHost.Dispatch(() => StopCode.None, (stop, window) => UseServiceHost.Serve(logons, ask, worker, stop, window), logons, scm_abandon,
                TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
            test.Join();
            return Marshal.PtrToStringAnsi(scm_events()).Trim() + (Released() ? "" : " unclean") + (logons.Read() == null ? "" : " open");
        };
        const string Started = "starting running:sessions open read free ";
        Func<string> answer = () =>
        {
            Wait(() => Payload() != null && (synthetic_open() & 2) == 0);
            string payload = Payload();
            return payload == null ? "none" : payload.Split(',')[5];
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
            Wait(() => synthetic_accepts() == 3 && (synthetic_open() & 2) == 0);
            logins.Add(Payload() ?? "none");
            scm_stop();
        });
        Expect("serves until stopped", Started + "stopping stopped:0:00000000", events);
        Expect("same login across a lock, none after a logoff", "True True none",
            (logins[0] != "none") + " " + (logins[0] == logins[1]) + " " + logins[2]);

        ask = (logon, stop) => UseStopCode.UserNotConfirmed | 0x21;
        Expect("declined: never listens", Started + "stopping stopped:1066:e0980121 0", drive(() => { }) + " " + synthetic_listens());
        ask = (logon, stop) => { stop.WaitHandle.WaitOne(); return UseStopCode.UserConfirmationTimeout; };
        events = drive(() => { Thread.Sleep(300); scm_stop(); });
        Expect("stopped while asking", Started + "stopping stopped:0:00000000 0", events + " " + synthetic_listens());
        ask = (logon, stop) => StopCode.None;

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
        Expect("payload names the VM, a login and the workload", "True", (fields.Length == 11 && fields[4] == "\"" + Vm + "\""
            && GuestRuntimeRegistration.Base64Url32.IsMatch(fields[5].Trim('"')) && Math.Abs(Clock() - long.Parse(fields[6])) < 60 && fields[7] == "\"work\"").ToString());
        byte[] service = new byte[16];
        synthetic_service(service);
        Expect("port 50116", "0000c3c4-facb-11e6-bd58-64006a7986d3", new Guid(service).ToString());

        // Refused before the guest gets a nonce to answer.
        Case("another VM", "stopped 0", s => { s.Peer = Guid.NewGuid(); s.Stopped = true; });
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

        Case("another person afterwards", "Login 1", Relogon(Point.Received, l => l.Sid = "S-1-5-21-1-2-3-1002"));
        Case("logged on again", "Login 1", Relogon(Point.Received, l => l.Luid++));
        Case("logon time differs", "Login 1", Relogon(Point.Received, l => l.LogonTime++));
        Case("signed out before signing", "Login 1", Relogon(Point.Signing, l => l.State = 4));
        Case("logoff notified before signing", "Login 1", When(Point.Signing, (s, logons) => logons.SessionChanged(Logoff, 2)));
        Case("locked meanwhile", "answered 2", Relogon(Point.Received, l => l.Flags = 0));
        Case("key failure", "signer 1", s => s.SignerFails = true);

        // Refused after signing: the signature exists but does not leave the host.
        Case("ended before the second nonce", "Response 2", s => s.Second = false);
        Case("bytes after the body", "Response 2", s => s.Extra = "x");
        Case("bytes after the second nonce", "Response 2", s => s.Trailing = "x");
        Case("direction left open", "Response 2", s => { s.End = 1; s.Stopped = true; });
        Case("reset after the second nonce", "Response 2", s => s.End = 2);
        Case("logged on again while signing", "Login 2", Relogon(Point.Signed, l => l.Luid++));
        Case("logoff notified while signing", "Login 2", When(Point.Signed, (s, logons) => logons.SessionChanged(Logoff, 2)));
        Case("stopped while signing", "Login 2", When(Point.Signed, (s, logons) => logons.Close()));
        Case("signature of another size", "Response 2", s => s.SignatureLength = 63);

        LogonChecks();
        SettingsChecks();
        ServiceChecks();
        ReuseChecks();

        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
