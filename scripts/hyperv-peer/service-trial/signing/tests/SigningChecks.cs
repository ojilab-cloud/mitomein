using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

// Runs both ends of the exchange against each other, over a synthetic pipe and a synthetic CNG.
// Answers that the real service never gives are checked in the joined trial. No evidence of Windows.
internal static class SigningChecks
{
    private const string Sid = "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820";
    private static int failures, checks;

    [DllImport("fake")] private static extern void fake_fail(int call);
    [DllImport("fake")] private static extern void fake_fail_release(int number);
    [DllImport("fake")] private static extern void fake_fail_after_export(int call);
    [DllImport("fake")] private static extern void fake_signature(int fault);
    [DllImport("fake")] private static extern int fake_opened();
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern int fake_signatures();
    [DllImport("fake")] private static extern void fake_replace_after_export();
    [DllImport("fake")] private static extern void fake_blob(int offset, byte value, int length);
    [DllImport("fake")] private static extern void pipe_reset(int peer, int fault);
    [DllImport("fake")] private static extern int pipe_open();
    [DllImport("fake")] private static extern int pipe_calls();
    [DllImport("fake")] private static extern int pipe_requests();
    [DllImport("fake")] private static extern int pipe_violations();
    [DllImport("fake")] private static extern int pipe_security([Out] byte[] descriptor);
    [DllImport("fake")] private static extern void pipe_owner(byte[] descriptor, int size);
    [DllImport("fake")] private static extern void ends_process(int id);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptExportKey(IntPtr key, IntPtr wrap, string type, IntPtr parameters, [Out] byte[] output, int size, out int written, int flags);

    private sealed class Process : ITrialProcess
    {
        public int Id { get { return 100; } }
        public bool HasExited { get; set; }
        public void Dispose() { }
    }

    private static void Expect(string name, object expected, object actual)
    {
        checks++;
        if (Equals(expected, actual)) return;
        failures++;
        Console.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (Exception) { return true; }
    }

    private static byte[] Descriptor(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void Protect(string sid)
    {
        byte[] descriptor = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(sid);
        SyntheticHostKey.Property("Security Descr", descriptor, descriptor.Length, 0);
    }

    private static byte[] point;
    private static string fingerprint;

    private static void Reset(int fault = -1)
    {
        SyntheticHostKey.Healthy();
        ServiceIdentity.Account = new SecurityIdentifier(Sid);
        Protect(Sid);
        pipe_reset(-1, fault);
        ends_process(100);
        byte[] blob = new byte[72];
        int written;
        NCryptExportKey(new IntPtr(0x1240), IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, 72, out written, 0x40);
        point = HyperVHostKeyInspection.PublicPointFromBlob(blob);
        fingerprint = HyperVHostKeyInspection.FingerprintFromBlob(blob);
    }

    private static void ExpectClean(string name)
    {
        Expect(name + ": open handles", "0 0", fake_open_handles() + " " + pipe_open());
        Expect(name + ": violations", "0 0", fake_bad_calls() + " " + pipe_violations());
    }

    // The service end in its real lifecycle, on its own thread. manage runs after it has started.
    // The clock of the manager is twenty times as fast, so that its limits pass quickly.
    private static string Exchange(Action<TrialPipeServer> manage)
    {
        Stopwatch clock = Stopwatch.StartNew();
        string states = null;
        using (TrialPipeServer server = TrialPipeServer.Create(delegate { return TimeSpan.FromTicks(clock.Elapsed.Ticks * 20); }))
        using (ManualResetEvent started = new ManualResetEvent(false))
        {
            Action stop = null;
            Thread service = new Thread(delegate()
            {
                states = SyntheticLifecycle.Run(5000, 5000, delegate(ServiceLifecycle.SigningWindow window, Action requestStop)
                {
                    using (CancellationTokenSource source = new CancellationTokenSource())
                    {
                        stop = delegate { requestStop(); source.Cancel(); };
                        started.Set();
                        Expect("the work reports no failure of its own", StopCode.None, TrialKeyWorker.Serve(source.Token, window));
                    }
                });
            });
            service.Start();
            started.WaitOne();
            try { manage(server); }
            finally { stop(); service.Join(); }
        }
        return states;
    }

    private static string Ask(string name, Action<TrialPipeServer> before = null)
    {
        TrialReplyStatus status = TrialReplyStatus.Unknown;
        bool connected = false;
        string states = Exchange(delegate(TrialPipeServer server)
        {
            if (Throws(delegate { server.Accept(new Process()); })) return;
            connected = true;
            if (before != null) before(server);
            status = TrialKeyExchange.Ask(server, fingerprint, point);
        });
        Expect(name + ": the service is healthy and stops", "StartPending Running StopPending Stopped", states);
        ExpectClean(name);
        return connected ? status.ToString() : "NotConnected";
    }

    private static void CheckExchange()
    {
        Reset();
        Expect("healthy", "Signed", Ask("healthy"));
        Expect("healthy: one request, one signature", "1 1", pipe_requests() + " " + fake_signatures());
        int calls = pipe_calls();
        byte[] descriptor = new byte[256];
        int size = pipe_security(descriptor);
        Array.Resize(ref descriptor, size);
        RawSecurityDescriptor pipe = new RawSecurityDescriptor(descriptor, 0);
        CommonAce ace = (CommonAce)pipe.DiscretionaryAcl[0];
        Expect("only the service may connect", "1 True " + Sid + " AccessAllowed 120083 None", pipe.DiscretionaryAcl.Count + " "
            + pipe.Owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) + " " + ace.SecurityIdentifier.Value + " " + ace.AceQualifier
            + " " + ace.AccessMask.ToString("X") + " " + ace.AceFlags);

        // Any call of either end fails once. The order of the two threads varies, the promise does not.
        for (int at = 1; at < calls; at++)
        {
            Reset(at);
            string answer = Ask("pipe call " + at);
            Expect("pipe call " + at + ": a signature was asked for", true, answer != "Signed" || (pipe_requests() == 1 && fake_signatures() == 1));
            Expect("pipe call " + at + ": refused means not asked", true, answer != "Refused" || pipe_requests() == 0);
        }

        Reset();
        byte[] foreign = Descriptor("O:BUG:BUD:(A;;FA;;;BU)");
        pipe_owner(foreign, foreign.Length);
        Ask("the pipe belongs to a user");
        Expect("the pipe belongs to a user: no request is read", 0, fake_signatures());

        Reset();
        ends_process(200);
        Expect("another process", "NotConnected", Ask("another process"));
        Reset();
        Expect("another process before the request", "Refused 0", Ask("another process before the request", delegate { ends_process(200); }) + " " + pipe_requests());
        Reset();
        byte[] other = (byte[])point.Clone();
        other[5] ^= 1;
        Expect("a fingerprint of another point", "Refused 0", Ask("a fingerprint of another point", delegate { point = other; }) + " " + pipe_requests());

        Reset();
        Exchange(delegate(TrialPipeServer server)
        {
            Process process = new Process();
            server.Accept(process);
            Expect("accepting twice", true, Throws(delegate { server.Accept(process); }));
            process.HasExited = true;
            Expect("the process has ended", true, Throws(server.RequireReady));
            process.HasExited = false;
            Expect("first request", TrialReplyStatus.Signed, TrialKeyExchange.Ask(server, fingerprint, point));
            Expect("second request", TrialReplyStatus.Unknown, TrialKeyExchange.Ask(server, fingerprint, point));
            Expect("second request: not sent", "1 1", pipe_requests() + " " + fake_signatures());
        });
        ExpectClean("two requests");
        Reset();
        // Stopped while it waits for a request that never comes.
        Expect("no request", "StartPending Running StopPending Stopped", Exchange(delegate(TrialPipeServer server) { server.Accept(new Process()); }));
        ExpectClean("no request");
        Reset();
        pipe_reset(-1, 0);
        Expect("no pipe", true, Throws(delegate { TrialPipeServer.Create(delegate { return TimeSpan.Zero; }); }));
    }

    private static string Answer(string requested = null)
    {
        byte[] nonce = new byte[32], digest = new byte[32];
        for (int i = 0; i < 32; i++) digest[i] = Convert.ToByte((requested ?? fingerprint).Substring(2 * i, 2), 16);
        nonce[3] = 7;
        byte[] signature;
        byte[] reply = SyntheticLifecycle.Within(delegate(ServiceLifecycle.SigningWindow window) {
            return TrialKeyWorker.Answer(window, TrialExchange.Request(digest, nonce)); });
        TrialReplyStatus status = TrialExchange.ParseReply(reply, out signature);
        if (status != TrialReplyStatus.Signed) return status.ToString();
        byte[] message = System.Text.Encoding.ASCII.GetBytes("[\"mitomein-hyperv-trial-signature-v1\",\"" + Sid + "\",\"" + fingerprint
            + "\",\"00000007" + new string((char)48, 56) + "\"]");
        return status + (SignatureCheck.Verifies(point, TrialExchange.Sha256(message), signature) ? " verified" : " wrong");
    }

    private static void CheckService()
    {
        const int OpenProvider = 1, OpenKey = 2, Export = 3, Sign = 4, Tbs = 5, OpenAlgorithm = 6, Import = 7, Verify = 8;
        Reset();
        Expect("the whole message is signed", "Signed verified", Answer());
        ExpectClean("the whole message is signed");
        foreach (KeyValuePair<int, string> each in new Dictionary<int, string> { { OpenProvider, "Refused" }, { OpenKey, "Refused" },
            { Export, "Unknown" }, { Sign, "Refused" }, { Tbs, "Refused" }, { OpenAlgorithm, "Refused" }, { Import, "Refused" }, { Verify, "Refused" } })
        {
            Reset();
            fake_fail(each.Key);
            Expect("CNG call " + each.Key, each.Value, Answer());
            fake_fail(0);
            ExpectClean("CNG call " + each.Key);
        }
        Reset();
        Expect("another key", "DifferentKey 0", Answer(new string((char)97, 64)) + " " + fake_signatures());
        ExpectClean("another key");
        Reset();
        fake_blob(0, 0, 72);
        Expect("no P-256 key", "Unknown 0", Answer() + " " + fake_signatures());
        Reset();
        fake_replace_after_export();
        Expect("the key is replaced after the first look", "DifferentKey 0", Answer() + " " + fake_signatures());
        ExpectClean("the key is replaced after the first look");
        Dictionary<string, Action> refused = new Dictionary<string, Action> {
            { "exportable", delegate { SyntheticHostKey.Property("Export Policy", 1); } },
            { "a key of a user", delegate { SyntheticHostKey.Property("Key Type", 0); } },
            { "another use", delegate { SyntheticHostKey.Property("Key Usage", 3); } },
            { "a key for another account", delegate { Protect(SyntheticHostKey.Service.Value); } },
            { "no TPM name", delegate { SyntheticHostKey.Property("PCP_TPM2BNAME", new byte[34], 34, 0); } },
        };
        foreach (KeyValuePair<string, Action> each in refused)
        {
            Reset();
            each.Value();
            Expect(each.Key, "Refused 0", Answer() + " " + fake_signatures());
            ExpectClean(each.Key);

            // Another key took the name after the first look, and more than its fingerprint is wrong.
            string replaced = "replaced by another key: " + each.Key;
            Reset();
            each.Value();
            fake_replace_after_export();
            Expect(replaced, "DifferentKey 0", Ask(replaced) + " " + fake_signatures());
        }
        // Refused before the key is opened again, so nobody saw whether it is still the right one.
        Reset();
        SyntheticHostKey.Property("Impl Type", 2);
        Expect("a software provider", "Unknown 0", Answer() + " " + fake_signatures());
        ExpectClean("a software provider");
        foreach (int call in new[] { OpenProvider, OpenKey, Export })
        {
            string name = "CNG call " + call + " fails after the first look";
            Reset();
            // Also refused for a property, which must not hide that the fingerprint is unreadable.
            SyntheticHostKey.Property("Export Policy", 1);
            fake_fail_after_export(call);
            Expect(name, "Unknown 0", Answer() + " " + fake_signatures());
            ExpectClean(name);
        }
        CheckRelease();
        foreach (int fault in new[] { 1, 2, 3 })
        {
            Reset();
            fake_signature(fault);
            Expect("signature fault " + fault, "Refused", Answer());
            ExpectClean("signature fault " + fault);
        }

        // Windows gives the service another account than the one the key is made for.
        SecurityIdentifier account;
        Reset();
        Expect("the account of the trial", StopCode.None, TrialKeyWorker.CheckAccount(out account));
        ServiceIdentity.Account = SyntheticHostKey.Service;
        Expect("another account ends the service before RUNNING", StopCode.NotDedicatedAccount, TrialKeyWorker.CheckAccount(out account));
        Expect("another account is not given out", null, account);
        Expect("another account: no provider or key is opened", "Refused 0", Answer() + " " + fake_opened());
        ServiceIdentity.Account = null;
        Expect("no account", StopCode.NotDedicatedAccount, TrialKeyWorker.CheckAccount(out account));
        ServiceIdentity.Result = StopCode.ForbiddenGroup;
        Expect("a refused token", StopCode.ForbiddenGroup, TrialKeyWorker.CheckAccount(out account));
    }

    // Releases 1 and 2 are those of the first look, 3 and 4 the key and the provider of the signer.
    // The manager deletes the key after Signed and Refused, so neither may be answered here.
    private static void CheckRelease()
    {
        Dictionary<string, Action> endings = new Dictionary<string, Action> {
            { "signed", delegate { } },
            { "refused", delegate { SyntheticHostKey.Property("Export Policy", 1); } },
            { "another key", delegate { SyntheticHostKey.Property("Export Policy", 1); fake_replace_after_export(); } },
        };
        foreach (KeyValuePair<string, Action> each in endings)
            for (int number = 1; number <= 4; number++)
            {
                string name = each.Key + ", release " + number + " fails";
                Reset();
                each.Value();
                fake_fail_release(number);
                Expect(name, "Unknown 1 0", Answer() + " " + fake_open_handles() + " " + fake_bad_calls());
            }
        Reset();
        TrialReplyStatus status = TrialReplyStatus.Signed;
        Expect("release fails, over the pipe: the service stops", "StartPending Running StopPending Stopped", Exchange(delegate(TrialPipeServer server)
        {
            server.Accept(new Process());
            fake_fail_release(3);
            status = TrialKeyExchange.Ask(server, fingerprint, point);
        }));
        Expect("release fails, over the pipe", "Unknown 1 1", status + " " + pipe_requests() + " " + fake_signatures());
    }

    private static void CheckFormat()
    {
        byte[] signature = new byte[64], ignored;
        signature[63] = 1;
        byte[] signed = TrialExchange.Reply(TrialReplyStatus.Signed, signature), refused = TrialExchange.Reply(TrialReplyStatus.Refused, null);
        Expect("signed", TrialReplyStatus.Signed, TrialExchange.ParseReply(signed, out ignored));
        Expect("refused", TrialReplyStatus.Refused, TrialExchange.ParseReply(refused, out ignored));
        for (int i = 0; i < refused.Length; i++)
        {
            byte[] changed = (byte[])refused.Clone();
            changed[i] ^= 0x40;
            Expect("changed byte " + i + " of a refusal", true, Throws(delegate { TrialExchange.ParseReply(changed, out ignored); }));
        }
        Expect("status 4", true, Throws(delegate { byte[] changed = (byte[])signed.Clone(); changed[8] = 4; TrialExchange.ParseReply(changed, out ignored); }));
        Expect("a refusal with a signature", true, Throws(delegate { TrialExchange.Reply(TrialReplyStatus.Refused, signature); }));
        Expect("signed without a signature", true, Throws(delegate { TrialExchange.Reply(TrialReplyStatus.Signed, null); }));
        byte[] request = TrialExchange.Request(new byte[32], new byte[32]);
        string one, two;
        Expect("a short request", true, Throws(delegate { byte[] cut = new byte[71]; Array.Copy(request, cut, 71); TrialExchange.ParseRequest(cut, out one, out two); }));
        request[7]++;
        Expect("a request of another version", true, Throws(delegate { TrialExchange.ParseRequest(request, out one, out two); }));
        Expect("the key of the service is the trial key", MachineKeyTrialTarget.KeyName, HyperVHostKeyInspection.KeyName);
    }

    public static int Main()
    {
        CheckFormat();
        CheckService();
        CheckExchange();
        Console.WriteLine(failures == 0 ? "signing-checks-passed ({0})" : "{1} of {0} failed", checks, failures);
        return failures == 0 ? 0 : 1;
    }
}
