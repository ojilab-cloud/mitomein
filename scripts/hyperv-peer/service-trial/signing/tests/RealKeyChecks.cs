using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

// Runs the real MachineKeyTrial behind the real channel of the manager against the real worker and
// signer of the service. All of them use one synthetic key store. No evidence of Windows.
internal static class RealKeyChecks
{
    private const int Before = 1, After = 2, Reopened = 3;
    private const int Failure = unchecked((int)0x80090020), Denied = unchecked((int)0x80090010);
    private static int failures, checks;

    [DllImport("fake")] private static extern void real_reset();
    [DllImport("fake")] private static extern void real_damage();
    [DllImport("fake")] private static extern void fake_fault(int at, int mode, int status);
    [DllImport("fake")] private static extern void fake_answer(string name, int phase, byte[] value, int length, int status);
    [DllImport("fake")] private static extern int fake_stored();
    [DllImport("fake")] private static extern int fake_deletions();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern IntPtr fake_bad();
    [DllImport("fake")] private static extern IntPtr fake_trace();
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int cng_fake_open_handles();
    [DllImport("fake")] private static extern int cng_fake_bad_calls();
    [DllImport("fake")] private static extern int fake_signatures();
    [DllImport("fake")] private static extern void pipe_reset(int peer, int fault);
    [DllImport("fake")] private static extern int pipe_open();
    [DllImport("fake")] private static extern int pipe_requests();
    [DllImport("fake")] private static extern int pipe_violations();

    private sealed class Process : ITrialProcess
    {
        public int Id { get { return 100; } }
        public bool HasExited { get { return false; } }
        public void Dispose() { }
    }

    private static void Expect(string name, object expected, object actual)
    {
        checks++;
        if (Equals(expected, actual)) return;
        failures++;
        Console.WriteLine("FAIL {0}\n  expected: {1}\n  actual:   {2}", name, expected, actual);
    }

    private static string[] Trace()
    {
        return Marshal.PtrToStringAnsi(fake_trace()).Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
    }

    private static void Reset()
    {
        real_reset();
        pipe_reset(-1, -1);
        ServiceIdentity.Result = StopCode.None;
        ServiceIdentity.Account = new SecurityIdentifier(MachineKeyTrialTarget.ServiceSid);
    }

    // One run of both ends, then what must hold after every run, whatever went wrong.
    private static Dictionary<string, string> Run(string name)
    {
        Stopwatch clock = Stopwatch.StartNew();
        KeyTrialResult result = null;
        string states = null;
        using (TrialKeyChannel channel = TrialKeyChannel.Open(delegate { return clock.Elapsed; }))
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
                        TrialKeyWorker.Serve(source.Token, window);
                    }
                });
            });
            service.Start();
            started.WaitOne();
            try
            {
                channel.Accept(new Process());
                result = channel.Run();
            }
            finally { stop(); service.Join(); }
        }

        Dictionary<string, string> report = new Dictionary<string, string> {
            { "outcome", result.Outcome.ToString() }, { "mayRemain", result.MayRemain.ToString() } };
        foreach (KeyValuePair<string, string> fact in result.Facts) report.Add(fact.Key, fact.Value);
        // Every report of the real key part fits into the receipt, and names what was refused.
        int code = (result.Outcome == KeyOutcome.Passed ? 0x53CC1649 : 0x53FC165B) | Array.IndexOf(new[] { "NotAttempted", "Passed", "Failed", "FailedMayRemain", "SignedMayRemain", "Unknown" },
            report["outcome"]) << 15, written;
        IList<string> receipt = TrialReceipt.Read(TrialReceipt.Write(code, result), out written);
        Expect(name + ": receipt", code + " " + (report.Count + 1), written + " " + receipt.Count);
        foreach (KeyValuePair<string, string> fact in report)
            Expect(name + ": receipt has " + fact.Key, true, receipt.Contains("key." + fact.Key + "=" + fact.Value));
        Expect(name + ": the check has a name", false, report["check"] == "Other");
        Expect(name + ": the service is healthy and stops", "StartPending Running StopPending Stopped", states);
        Expect(name + ": violations", "0 0 0 ", fake_bad_calls() + " " + cng_fake_bad_calls() + " " + pipe_violations() + " "
            + Marshal.PtrToStringAnsi(fake_bad()));
        Expect(name + ": open handles", "0 0 0", fake_open_handles() + " " + cng_fake_open_handles() + " " + pipe_open());
        Expect(name + ": at most one request, signature and deletion", true,
            pipe_requests() <= 1 && fake_signatures() <= 1 && fake_deletions() <= 1);
        Expect(name + ": a remaining key is reported", false, fake_stored() != 0 && !result.MayRemain);
        Expect(name + ": the limit is stated", "unconfirmed", report["initialProtection"]);
        if (report["useStarted"] == "True" && report["service"] != "Passed" && report["service"] != "Failed")
            Expect(name + ": a key that may be in use is kept", "1 0 True", Key(report));
        if (result.Outcome == KeyOutcome.Passed)
            Expect(name + ": passed only with one signature", "1 0 1 False", fake_signatures() + " " + Key(report));
        return report;
    }

    // What the store holds, how often it was asked to delete, and what the manager says about it.
    private static string Key(Dictionary<string, string> report)
    {
        return fake_stored() + " " + fake_deletions() + " " + report["mayRemain"];
    }

    private static string Summary(Dictionary<string, string> report)
    {
        return report["outcome"] + " " + report["stage"] + " " + report["reopen"] + " " + report["service"] + ", " + Key(report);
    }

    // The calls of the service in an undisturbed run: from its first look to the deletion. The
    // manager opens the provider twice before, to create the key and to open it by name.
    private static List<int> ServiceCalls(string[] trace)
    {
        List<int> providers = new List<int>(), calls = new List<int>();
        for (int i = 0; i < trace.Length; i++) if (trace[i] == "provider") providers.Add(i);
        Expect("two openings by the service, three by the manager", 5, providers.Count);
        for (int i = providers[2]; i < Array.IndexOf(trace, "delete"); i++) calls.Add(i);
        return calls;
    }

    private static void CheckResults()
    {
        Reset();
        Dictionary<string, string> report = Run("healthy");
        StringBuilder text = new StringBuilder();
        foreach (KeyValuePair<string, string> fact in report) text.Append(fact.Key).Append('=').Append(fact.Value).Append(' ');
        Expect("healthy", "outcome=Passed mayRemain=False stage=Completed check=None status=0x00000000 reopen=Same reopenStatus=0x00000000 "
            + "useStarted=True service=Passed createAttempted=True finalize=Succeeded deleteStatus=0x00000000 absenceStatus=0x80090016 releaseFailed=False "
            + "initialProtection=unconfirmed ", text.ToString());

        // The descriptor allows only the service, so Windows may deny the manager. The service is then
        // the only one to see what is wrong with the stored key.
        int reopen = Array.IndexOf(Trace(), "open") + 1;
        byte[] other = new byte[72], exportable = BitConverter.GetBytes(1);
        Encoding.ASCII.GetBytes("ECS1").CopyTo(other, 0);
        other[4] = 32;
        Reset();
        fake_fault(reopen, Before, Denied);
        Expect("denied", "Passed Completed Denied Passed, 0 1 False", Summary(Run("denied")));
        Reset();
        fake_fault(reopen, Before, Denied);
        fake_answer("Export Policy", Reopened, exportable, 4, 0);
        Expect("refused by the service", "Failed Use Denied Failed, 0 1 False 0", Summary(Run("refused by the service")) + " " + fake_signatures());
        Reset();
        fake_fault(reopen, Before, Denied);
        fake_answer("blob", Reopened, other, 72, 0);
        Expect("another key", "FailedMayRemain Use Denied DifferentKey, 1 0 True 0", Summary(Run("another key")) + " " + fake_signatures());
    }

    // The signer releases its handles after it has signed or refused. Neither may hide a failure.
    private static void CheckRelease()
    {
        foreach (bool damaged in new[] { false, true })
        {
            string ending = damaged ? "refused signature" : "signed";
            Reset();
            if (damaged) real_damage();
            Expect(ending, damaged ? "Failed Use Same Failed, 0 1 False" : "Passed Completed Same Passed, 0 1 False", Summary(Run(ending)));
            string[] trace = Trace();
            int releases = 0;
            foreach (int call in ServiceCalls(trace))
            {
                if (trace[call] != "free") continue;
                string name = ending + ", release " + ++releases + " of the service fails";
                Reset();
                if (damaged) real_damage();
                fake_fault(call + 1, Before, Failure);
                Dictionary<string, string> report = Run(name);
                Expect(name, "FailedMayRemain Use Same Unknown, 1 0 True", Summary(report));
                // The manager released its own handles, and says that it did not try to delete.
                Expect(name + ": report", "False NotRecorded NotRecorded",
                    report["releaseFailed"] + " " + report["deleteStatus"] + " " + report["absenceStatus"]);
                // The first two belong to the look before the signature.
                Expect(name + ": signatures", releases > 2 ? 1 : 0, fake_signatures());
            }
            Expect(ending + ": releases of the service", 4, releases);
        }
    }

    // Every call of either end to the key store fails once, without its effect and after it.
    private static int CheckEveryCall()
    {
        Reset();
        Run("trace");
        string[] trace = Trace();
        List<int> service = ServiceCalls(trace);
        int delete = Array.IndexOf(trace, "delete");
        for (int call = 0; call < trace.Length; call++)
            foreach (int mode in new[] { Before, After })
            {
                string name = trace[call] + " #" + (call + 1) + (mode == Before ? " before" : " after");
                Reset();
                fake_fault(call + 1, mode, Failure);
                Dictionary<string, string> report = Run(name);
                Expect(name + ": passed", false, report["outcome"] == "Passed");
                if (service.Contains(call) && trace[call] == "export")
                    Expect(name, "FailedMayRemain Use Same Unknown, 1 0 True", Summary(report));
                if (trace[call] == "sign")
                    Expect(name, "Failed Use Same Failed, 0 1 False", Summary(report));
                // The signature is good, but nobody saw that the key is gone.
                if (call >= delete && trace[call] != "free")
                    Expect(name, "SignedMayRemain Delete Passed 1 True", report["outcome"] + " " + report["stage"] + " " + report["service"]
                        + " " + fake_deletions() + " " + report["mayRemain"]);
            }
        return trace.Length;
    }

    public static int Main()
    {
        CheckResults();
        CheckRelease();
        int calls = CheckEveryCall();
        Console.WriteLine(failures == 0 ? "real-key-checks-passed ({0}, calls={2})" : "{1} of {0} failed", checks, failures, calls);
        return failures == 0 ? 0 : 1;
    }
}
