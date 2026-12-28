using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

// Runs the joined service path against the existing SCM/CNG, Winsock and WMI stand-ins.
// The peer, the PoP and the signature marker are synthetic; nothing here is evidence
// about Windows, a VM or a key.
internal static class JoinChecks
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Scenario
    {
        public uint OpenStatus, PropertyStatus, PropertyValue, PropertySize, FreeStatus;
        public uint StopWhen, BlockOpenMs, RejectState;
    }

    [DllImport("fake")] private static extern void fake_reset(ref Scenario scenario);
    [DllImport("fake")] private static extern IntPtr fake_events();
    [DllImport("fake")] private static extern void fake_stop();
    [DllImport("fake")] private static extern void fake_abandon();
    [DllImport("Ws2_32.dll")]
    private static extern void synthetic_reset(byte[] vm, int family, byte[] request, int length,
        int receiveChunk, int end, int delay, int sendChunk, int resetOnSend);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_reconnect();
    [DllImport("Ws2_32.dll")] private static extern void synthetic_refuse_bind();
    [DllImport("Ws2_32.dll")] private static extern void synthetic_fail(int stage, int code, int count);
    [DllImport("Ws2_32.dll")] private static extern int synthetic_listens();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_accepts();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_startups();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_open();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_bad_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_sent(byte[] output);

    private sealed class MarkerSigner
    {
        public int Calls;
        public Action Before = delegate { };
        public byte[] Sign(ServiceLifecycle.SigningWindow window, GuestRegistrationObservation observation)
        {
            return window.Run(delegate
            {
                Calls++;
                Before();
                return Marker(observation.GetPayload());
            });
        }
    }

    private const string Origin = "https://broker.invalid", Host = "synthetic-parent";
    private const string Clean = "starting running open read free stopping stopped:0:00000000";
    private static readonly Guid Vm = Guid.NewGuid();
    private static readonly string Challenge = Encode(new byte[32]);
    private static readonly long IssuedAt =
        (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / TimeSpan.TicksPerSecond - 10;
    private static int failures;

    private static void Expect(string name, object expected, object actual)
    {
        bool passed = Equals(expected, actual);
        if (!passed) failures++;
        Console.WriteLine("{0} {1}{2}", passed ? "ok  " : "FAIL", name,
            passed ? "" : string.Format("\n  expected: {0}\n  actual:   {1}", expected, actual));
    }

    private static byte[] Marker(byte[] payload)
    {
        using (SHA512 sha = SHA512.Create()) return sha.ComputeHash(payload);
    }

    private static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    // Injected by these checks only; no product path supplies one yet.
    private static GuestRegistrationApproval Approve()
    {
        return new GuestRegistrationApproval(new GuestRegistrationTrust(Origin, Host), Vm, Challenge, IssuedAt, IssuedAt + 300);
    }

    private static byte[] Request()
    {
        string payload = Encode(Encoding.ASCII.GetBytes("[\"mitomein-hyperv-guest-registration-v1\",\"" + Origin + "\",\""
            + Challenge + "\"," + IssuedAt + "," + (IssuedAt + 300) + ",\"" + Host + "\",\"" + Vm + "\",1000,\"workload\",\""
            + Encode(new byte[1952]) + "\"]"));
        List<byte> request = new List<byte>(Encoding.ASCII.GetBytes("mitomein-hyperv-guest-registration-request-v1\n"));
        request.Add((byte)(payload.Length >> 8));
        request.Add((byte)payload.Length);
        request.AddRange(Encoding.ASCII.GetBytes(payload + Encode(new byte[3309])));
        return request.ToArray();
    }

    private static void ShowRunningVm()
    {
        Fake.Rows.Add(new Dictionary<string, object> {
            { "CreationClassName", "Msvm_ComputerSystem" }, { "Name", Vm.ToString("D").ToUpperInvariant() },
            { "EnabledState", (ushort)2 }, { "HealthState", (ushort)5 }, { "OperationalStatus", new ushort[] { 2 } },
        });
    }

    private static void Until(Func<bool> condition)
    {
        for (int i = 0; i < 1000; i++)
        {
            if (condition()) return;
            Thread.Sleep(5);
        }
        throw new TimeoutException("The synthetic peer did not reach the expected state.");
    }

    private static bool Closed(int connections) { return synthetic_accepts() == connections && synthetic_open() == 1; }

    // One service run: a VM that is visible and running, a valid request, and a healthy provider,
    // unless the arrangement changes them. drive must lead to a stop.
    private static string Serve(MarkerSigner signer, Action arrange, Action drive, Guid accepted, int family = 34,
        uint identity = StopCode.None, uint providerValue = 1, uint rejectState = 0, int stopMilliseconds = 5000,
        int signingMilliseconds = 5000, GuestRegistrationApproval approval = null, int resetOnSend = 0)
    {
        Scenario scenario = new Scenario { PropertyValue = providerValue, PropertySize = 4, RejectState = rejectState };
        byte[] request = Request();
        fake_reset(ref scenario);
        synthetic_reset(accepted.ToByteArray(), family, request, request.Length, 65536, 0, 0, resetOnSend == 0 ? 65536 : 10, resetOnSend);
        Fake.Reset();
        ShowRunningVm();
        arrange();
        RegistrationWorker worker = new RegistrationWorker(approval ?? Approve(), 50123, 30, signer.Sign);
        Thread service = new Thread(delegate()
        {
            ServiceHost.Dispatch(delegate { return identity; }, worker.Run, fake_abandon,
                TimeSpan.FromSeconds(5), TimeSpan.FromMilliseconds(stopMilliseconds),
                TimeSpan.FromMilliseconds(signingMilliseconds));
        });
        service.IsBackground = true;
        service.Start();
        drive();
        if (!service.Join(10000)) throw new TimeoutException("The service did not stop.");
        return Marshal.PtrToStringAnsi(fake_events()).Trim();
    }

    private static string Serve(MarkerSigner signer, Action arrange, Action drive) { return Serve(signer, arrange, drive, Vm); }

    private static void Nothing() { }

    private static byte[] Sent()
    {
        byte[] sent = new byte[65536];
        Array.Resize(ref sent, synthetic_sent(sent));
        return sent;
    }

    // sent bytes, signer calls, WMI queries, then sockets, Winsock references and misuse left behind.
    private static string Effects(MarkerSigner signer)
    {
        return string.Join(" ", Sent().Length, signer.Calls, Fake.Queries,
            synthetic_open() + synthetic_startups() + synthetic_bad_calls() + Fake.OpenHandles);
    }

    private static bool AnsweredFor(Guid vm)
    {
        byte[] sent = Sent(), header = Encoding.ASCII.GetBytes("mitomein-hyperv-guest-registration-response-v1\n");
        if (sent.Length < header.Length + 2) return false;
        int length = sent[header.Length] << 8 | sent[header.Length + 1];
        if (sent.Length != header.Length + 2 + length + 64) return false;
        byte[] payload = new byte[length], signature = new byte[64];
        Array.Copy(sent, header.Length + 2, payload, 0, length);
        Array.Copy(sent, header.Length + 2 + length, signature, 0, 64);
        return Encoding.ASCII.GetString(sent, 0, header.Length) == Encoding.ASCII.GetString(header)
            && Encoding.ASCII.GetString(payload).StartsWith("[\"mitomein-hyperv-guest-observation-v1\",\"" + Origin + "\",\""
                + Host + "\",\"" + vm + "\",\"" + Challenge + "\",\"", StringComparison.Ordinal)
            && Convert.ToBase64String(signature) == Convert.ToBase64String(Marker(payload));
    }

    private static void CheckExchange()
    {
        MarkerSigner signer = new MarkerSigner();
        bool answered = false;
        Expect("running VM: one answer, then a clean stop", Clean, Serve(signer, Nothing,
            delegate { Until(delegate { return Closed(1); }); answered = AnsweredFor(Vm); fake_stop(); }));
        Expect("running VM: the response is the signed observation of the accepted VM", true, answered);
        Expect("running VM: one signature and one lookup", "1 1 0", Effects(signer).Split(new[] { ' ' }, 2)[1]);
        Expect("running VM: only the accepted VM is looked up", true,
            Fake.LastQuery.EndsWith("WHERE Name = '" + Vm.ToString("D").ToUpperInvariant() + "'", StringComparison.Ordinal));

        signer = new MarkerSigner();
        string refused = null;
        Expect("invisible VM: the service keeps serving", Clean, Serve(signer, Fake.Rows.Clear, delegate
        {
            Until(delegate { return Closed(1); });
            refused = Sent().Length + " " + signer.Calls + " " + Fake.Queries;
            ShowRunningVm();
            synthetic_reconnect();
            Until(delegate { return Closed(2); });
            answered = AnsweredFor(Vm);
            fake_stop();
        }));
        Expect("invisible VM: no response and no signature after one lookup", "0 0 1", refused);
        Expect("invisible VM: a later visible one is answered", true, answered);

        signer = new MarkerSigner();
        Expect("PoP for another VM: clean stop", Clean, Serve(signer, Nothing,
            delegate { Until(delegate { return Closed(1); }); fake_stop(); }, Guid.NewGuid()));
        Expect("PoP for another VM: no response, signature or lookup", "0 0 0 0", Effects(signer));
    }

    // A further service run holding the same approval: sent bytes, signatures, lookups, leftovers.
    private static string Retry(GuestRegistrationApproval approval)
    {
        MarkerSigner signer = new MarkerSigner();
        Expect("  a further run with that approval only refuses", Clean, Serve(signer, Nothing,
            delegate { Until(delegate { return Closed(1); }); fake_stop(); }, Vm, approval: approval));
        return Effects(signer);
    }

    private static void CheckApproval()
    {
        const string nothing = "0 0 0 0";
        MarkerSigner signer = new MarkerSigner();
        GuestRegistrationApproval approval = Approve();
        int lost = 0;
        Expect("lost response: the service keeps serving", Clean, Serve(signer, Nothing, delegate
        {
            Until(delegate { return Closed(1); });
            lost = Sent().Length;
            synthetic_reconnect();
            Until(delegate { return Closed(2); });
            fake_stop();
        }, Vm, approval: approval, resetOnSend: 1));
        Expect("lost response: it was cut short", 10, lost);
        Expect("lost response: the same request is not looked up or signed again", "0 1 1 0", Effects(signer));
        Expect("lost response: still spent", nothing, Retry(approval));

        approval = Approve();
        Serve(new MarkerSigner { Before = delegate { throw new InvalidOperationException(); } }, Nothing, Nothing, Vm, approval: approval);
        Expect("failed signer: spent", nothing, Retry(approval));

        approval = Approve();
        Serve(new MarkerSigner(), Nothing, delegate { Until(delegate { return Closed(1); }); fake_stop(); }, Vm, family: 1, approval: approval);
        Expect("stop before any use: revoked", nothing, Retry(approval));

        CheckConcurrentUse();
    }

    // All callers pass the first check while the approval is unused; one may obtain an observation.
    private static void CheckConcurrentUse()
    {
        const int callers = 8;
        string request = Encoding.ASCII.GetString(Request());
        int start = request.IndexOf('\n') + 3, signature = request.Length - 4412;
        GuestRegistrationApproval approval = Approve();
        int observed = 0, refused = 0;
        using (Barrier lookup = new Barrier(callers))
        {
            Thread[] threads = new Thread[callers];
            for (int i = 0; i < callers; i++)
            {
                threads[i] = new Thread(delegate()
                {
                    try
                    {
                        GuestRegistrationObservation.Create(approval, Vm, request.Substring(start, signature - start), request.Substring(signature),
                            delegate(Guid id) { lookup.SignalAndWait(5000); return new HyperVInventoryEntry(id, "Running"); },
                            delegate { return IssuedAt; });
                        Interlocked.Increment(ref observed);
                    }
                    catch (GuestRegistrationRefusedException failed)
                    {
                        if (failed.Refusal == GuestRegistrationRefusal.Approval) Interlocked.Increment(ref refused);
                    }
                });
                threads[i].Start();
            }
            foreach (Thread thread in threads) thread.Join();
        }
        Expect("concurrent use: one observation, the rest refused", "1 7", observed + " " + refused);
    }

    private static void CheckStop()
    {
        MarkerSigner signer = new MarkerSigner();
        Expect("stop while waiting for a guest", Clean, Serve(signer, Nothing,
            delegate { Until(delegate { return Closed(1); }); fake_stop(); }, Vm, family: 1));
        Expect("stop while waiting: no effect", "0 0 0 0", Effects(signer));

        signer = new MarkerSigner();
        ManualResetEvent lookup = new ManualResetEvent(false);
        Expect("stop during the lookup", Clean, Serve(signer, delegate { Fake.Block = lookup; }, delegate
        {
            Until(delegate { return Fake.Queries == 1; });
            fake_stop();
            Until(delegate { return Marshal.PtrToStringAnsi(fake_events()).Contains("stopping"); });
            lookup.Set();
        }));
        Expect("stop during the lookup: no response or signature", "0 0 1 0", Effects(signer));

        signer = new MarkerSigner { Before = delegate
        {
            fake_stop();
            Until(delegate { return Marshal.PtrToStringAnsi(fake_events()).Contains("stopping"); });
        } };
        Expect("stop during the signature", Clean, Serve(signer, Nothing, Nothing));
        Expect("stop during the signature: it is not sent", "0 1 1 0", Effects(signer));

        ManualResetEvent stuck = new ManualResetEvent(false);
        signer = new MarkerSigner { Before = delegate { fake_stop(); stuck.WaitOne(); } };
        Expect("stuck signer is never reported as STOPPED", "starting running open read free stopping abandoned",
            Serve(signer, Nothing, Nothing, Vm, stopMilliseconds: 300));
        stuck.Set(); // Let the abandoned worker leave the stand-ins before the next run.
        Until(delegate { return synthetic_open() == 0 && synthetic_startups() == 0; });
        Expect("stuck signer: a late signature is not sent", 0, Sent().Length);
    }

    private static void CheckSigningLimit()
    {
        const string abandoned = "starting running open read free stopping abandoned";
        ManualResetEvent stuck = new ManualResetEvent(false);
        MarkerSigner signer = new MarkerSigner { Before = delegate { stuck.WaitOne(); } };
        Expect("stuck signer ends the process without a stop request", abandoned,
            Serve(signer, Nothing, Nothing, Vm, signingMilliseconds: 300));
        stuck.Set();
        Until(delegate { return synthetic_open() == 0 && synthetic_startups() == 0; });
        Expect("stuck signer: no late response, further connection or signature", "0 1 1", string.Join(" ",
            Sent().Length, synthetic_accepts(), signer.Calls));

        // The stop limit alone would allow five more seconds.
        stuck = new ManualResetEvent(false);
        signer = new MarkerSigner { Before = delegate { fake_stop(); stuck.WaitOne(); } };
        Stopwatch elapsed = Stopwatch.StartNew();
        Expect("a stop does not extend the signature", abandoned, Serve(signer, Nothing, Nothing, Vm, signingMilliseconds: 300));
        Expect("a stop does not extend the signature: ended early", true, elapsed.ElapsedMilliseconds < 2500);
        stuck.Set();
        Until(delegate { return synthetic_open() == 0 && synthetic_startups() == 0; });
        Expect("a stop does not extend the signature: no late response", 0, Sent().Length);

        signer = new MarkerSigner();
        bool answered = false;
        Expect("waiting longer than the signing limit is allowed", Clean, Serve(signer, Fake.Rows.Clear, delegate
        {
            Until(delegate { return synthetic_accepts() == 1; });
            Thread.Sleep(900);
            ShowRunningVm();
            synthetic_reconnect();
            Until(delegate { return Closed(2); });
            answered = AnsweredFor(Vm);
            Thread.Sleep(900);
            fake_stop();
        }, Vm, signingMilliseconds: 300));
        Expect("waiting longer than the signing limit: the next guest is answered", "True 1", answered + " " + signer.Calls);
    }

    private static void CheckFailures()
    {
        MarkerSigner signer = new MarkerSigner { Before = delegate { throw new InvalidOperationException(); } };
        Expect("failed signer ends the service", "starting running open read free stopping stopped:1066:e0980032",
            Serve(signer, Nothing, Nothing));
        Expect("failed signer: no response", "0 1 1 0", Effects(signer));

        signer = new MarkerSigner();
        Expect("unavailable listener ends the service", "starting running open read free stopping stopped:1066:e0980031",
            Serve(signer, synthetic_refuse_bind, Nothing));
        Expect("unavailable listener: no effect", "0 0 0 0", Effects(signer));

        bool answered = false;
        Expect("aborted pending connection: the service keeps serving", Clean, Serve(signer,
            delegate { synthetic_fail(1, 10053, 1); },
            delegate { Until(delegate { return Closed(1); }); answered = AnsweredFor(Vm); fake_stop(); }));
        Expect("aborted pending connection: the next one is answered", true, answered);

        signer = new MarkerSigner();
        Expect("failed listener ends the service", "starting running open read free stopping stopped:1066:e0980021",
            Serve(signer, delegate { synthetic_fail(1, 10024, 1); }, Nothing));
        Expect("failed listener: no effect", "0 0 0 0", Effects(signer));

        // Nothing may listen before the dedicated account, RUNNING and the provider are confirmed.
        Expect("rejected identity", "starting stopped:1066:e0980002",
            Serve(signer, Nothing, Nothing, Vm, identity: StopCode.NotDedicatedAccount));
        Expect("rejected identity: no listener", 0, synthetic_listens());
        Expect("RUNNING not accepted", "starting rejected stopped:1066:e0980022", Serve(signer, Nothing, Nothing, Vm, rejectState: 4));
        Expect("RUNNING not accepted: no listener", 0, synthetic_listens());
        Expect("software provider", "starting running open read free stopping stopped:1066:e0980013",
            Serve(signer, Nothing, Nothing, Vm, providerValue: 2));
        Expect("software provider: no listener", 0, synthetic_listens());
    }

    public static int Main()
    {
        List<string> signers = new List<string>();
        foreach (Type type in Assembly.GetExecutingAssembly().GetTypes())
            if (type.IsClass && typeof(IGuestRegistrationObservationSigner).IsAssignableFrom(type)) signers.Add(type.Name);
        // WindowSigner only forwards to the function it is given.
        Expect("no signer besides the one in this check", "WindowSigner", string.Join(" ", signers));
        CheckExchange();
        CheckApproval();
        CheckStop();
        CheckSigningLimit();
        CheckFailures();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
