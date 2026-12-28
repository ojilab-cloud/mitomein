using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// Runs the unmodified trial against the existing Winsock, CNG and WMI stand-ins. The guest,
// the PoP signature and the key are synthetic; nothing here is evidence about Windows or a VM.
internal static class TrialChecks
{
    [DllImport("Ws2_32.dll")]
    private static extern void synthetic_reset(byte[] vm, int family, byte[] request, int length,
        int receiveChunk, int end, int delay, int sendChunk, int resetOnSend);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_refuse_bind();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_accepts();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_startups();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_open();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_bad_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_sent(byte[] output);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_service(byte[] output);
    [DllImport("Ws2_32.dll")] private static extern void trial_wait();
    [DllImport("Ws2_32.dll")] private static extern void trial_offer(byte[] request, int length);
    [DllImport("ncrypt.dll")] private static extern void fake_reset();
    [DllImport("ncrypt.dll")] private static extern void fake_property(string name, byte[] value, int length, int status);
    [DllImport("ncrypt.dll")] private static extern void fake_block(int block);
    [DllImport("ncrypt.dll")] private static extern void fake_fail(int call);
    [DllImport("ncrypt.dll")] private static extern int fake_open_handles();
    [DllImport("ncrypt.dll")] private static extern int fake_bad_calls();
    [DllImport("ncrypt.dll")] private static extern int fake_signatures();
    [DllImport("ncrypt.dll")] private static extern int fake_verify(byte[] blob, byte[] hash, byte[] signature);
    [DllImport("ncrypt.dll")] private static extern void trial_cng(int createFails, int releaseFails);
    [DllImport("ncrypt.dll")] private static extern int trial_created();

    private static readonly Guid Vm = Guid.NewGuid();
    private static readonly TextWriter Report = Console.Out;
    private static readonly Regex Announcement = new Regex(
        "\\A\\{\"challenge\":\"([A-Za-z0-9_-]{43})\",\"issuedAt\":([0-9]+),\"expiresAt\":([0-9]+),\"publicPoint\":\"([A-Za-z0-9_-]{87})\"\\}\\z");
    private static int failures;

    // The defaults are one healthy run. Announced sees the first line and returns the guest's request.
    private sealed class Case
    {
        public string[] Arguments = { Vm.ToString("D") };
        public Guid Accepted = Vm;
        public Action Arrange = delegate { };
        public Func<Match, byte[]> Announced = delegate(Match line) { return Request(line, line.Groups[1].Value, Vm); };
        public int TotalMilliseconds = 8000, SigningMilliseconds = 5000, End;
        public Action Abandoned = delegate { };
    }

    private static void Expect(string name, object expected, object actual)
    {
        bool passed = Equals(expected, actual);
        if (!passed) failures++;
        Report.WriteLine("{0} {1}{2}", passed ? "ok  " : "FAIL", name,
            passed ? "" : string.Format("\n  expected: {0}\n  actual:   {1}", expected, actual));
    }

    private static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static byte[] Decode(string value)
    {
        return Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4));
    }

    private static byte[] Request(Match line, string challenge, Guid vm)
    {
        string payload = Encode(Encoding.ASCII.GetBytes("[\"mitomein-hyperv-guest-registration-v1\",\"https://broker.invalid\",\""
            + challenge + "\"," + line.Groups[2].Value + "," + line.Groups[3].Value + ",\"trial-host-v1\",\"" + vm
            + "\",1000,\"workload\",\"" + Encode(new byte[1952]) + "\"]"));
        List<byte> request = new List<byte>(Encoding.ASCII.GetBytes("mitomein-hyperv-guest-registration-request-v1\n"));
        request.Add((byte)(payload.Length >> 8));
        request.Add((byte)payload.Length);
        request.AddRange(Encoding.ASCII.GetBytes(payload + Encode(new byte[3309])));
        return request.ToArray();
    }

    private static void ShowVm(ushort enabled)
    {
        Fake.Rows.Clear();
        Fake.Rows.Add(new Dictionary<string, object> {
            { "CreationClassName", "Msvm_ComputerSystem" }, { "Name", Vm.ToString("D").ToUpperInvariant() },
            { "EnabledState", enabled }, { "HealthState", (ushort)5 }, { "OperationalStatus", new ushort[] { 2 } },
        });
    }

    // Exit code, last line, then lines printed, keys created, signatures, response bytes, lookups, and leftovers.
    private static string Run(Case test, out string first)
    {
        synthetic_reset(test.Accepted.ToByteArray(), 34, new byte[0], 0, 65536, test.End, 0, 65536, 0);
        trial_wait();
        fake_reset();
        fake_property("Impl Type", BitConverter.GetBytes(1), 4, 0);
        trial_cng(0, 0);
        Fake.Reset();
        ShowVm(2);
        test.Arrange();
        StringBuilder text = new StringBuilder();
        Console.SetOut(TextWriter.Synchronized(new StringWriter(text)));
        int code = -1;
        Thread process = new Thread(delegate()
        {
            code = HostTrial.Run(test.Arguments, TimeSpan.FromMilliseconds(test.TotalMilliseconds),
                TimeSpan.FromMilliseconds(test.SigningMilliseconds), delegate { });
        });
        process.Start();
        bool offered = false;
        Stopwatch elapsed = Stopwatch.StartNew();
        while (!process.Join(10))
        {
            if (elapsed.ElapsedMilliseconds > 20000) throw new TimeoutException("The trial did not end.");
            string line = text.ToString().Split('\n')[0];
            if (offered || !line.EndsWith("}", StringComparison.Ordinal)) continue;
            offered = true;
            byte[] request = test.Announced(Announcement.Match(line));
            if (request != null) trial_offer(request, request.Length);
        }
        string[] lines = text.ToString().TrimEnd('\n').Split('\n');
        first = lines[0];
        byte[] sent = new byte[65536];
        string result = string.Join(" ", code, lines[lines.Length - 1], lines.Length, trial_created(), fake_signatures(),
            synthetic_sent(sent) > 0, Fake.Queries,
            synthetic_open() + synthetic_startups() + synthetic_bad_calls() + fake_open_handles() + fake_bad_calls() + Fake.OpenHandles);
        test.Abandoned();
        return result;
    }

    private static void Check(string name, string expected, Case test)
    {
        string first;
        Expect(name, expected, Run(test, out first));
    }

    private static void CheckAnswer()
    {
        string first;
        long before = Now();
        Expect("approved guest: one signature, one answer, everything released", "0 trial-Answered 2 1 1 True 2 0", Run(new Case(), out first));
        Match line = Announcement.Match(first);
        Expect("the first line is the announcement", true, line.Success);
        long issued = long.Parse(line.Groups[2].Value), expires = long.Parse(line.Groups[3].Value);
        Expect("the challenge is current for 240 seconds", true, issued >= before && issued <= Now() && expires - issued == 240);
        byte[] service = new byte[16], sent = new byte[65536];
        synthetic_service(service);
        Expect("the service GUID is port 50101", "0000c3b5-facb-11e6-bd58-64006a7986d3", new Guid(service).ToString("D"));

        Array.Resize(ref sent, synthetic_sent(sent));
        int start = 49, length = sent[47] << 8 | sent[48];
        byte[] payload = new byte[length], signature = new byte[64], blob = new byte[72], hash;
        Expect("the response has its exact length", start + length + 64, sent.Length);
        Array.Copy(sent, start, payload, 0, length);
        Array.Copy(sent, start + length, signature, 0, 64);
        Array.Copy(Decode(line.Groups[4].Value), 1, blob, 8, 64);
        using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(payload);
        Expect("the announced public point verifies the observation", 1, fake_verify(blob, hash, signature));
        Expect("the observation names the fixed target, accepted VM and announced challenge", true, Encoding.ASCII.GetString(payload)
            .StartsWith("[\"mitomein-hyperv-guest-observation-v1\",\"https://broker.invalid\",\"trial-host-v1\",\"" + Vm + "\",\""
                + line.Groups[1].Value + "\",\"", StringComparison.Ordinal));

        string second;
        Run(new Case(), out second);
        Expect("each run has its own challenge", false, line.Groups[1].Value == Announcement.Match(second).Groups[1].Value);
    }

    private static long Now()
    {
        return (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / TimeSpan.TicksPerSecond;
    }

    private static void CheckRefusals()
    {
        foreach (string[] arguments in new[] { new string[0], new[] { Vm.ToString("D"), "x" }, new[] { Vm.ToString("B") },
            new[] { "ABCDEF01-2222-3333-4444-555555555555" }, new[] { Guid.Empty.ToString("D") }, new[] { "--help" } })
            Check("refused arguments: " + arguments.Length, "2 trial-arguments-refused 1 0 0 False 0 0", new Case { Arguments = arguments });

        Check("software provider", "1 trial-stopped-at-provider 1 0 0 False 0 0",
            new Case { Arrange = delegate { fake_property("Impl Type", BitConverter.GetBytes(2), 4, 0); } });
        Check("invisible VM: no key", "1 trial-stopped-at-inventory 1 0 0 False 1 0", new Case { Arrange = Fake.Rows.Clear });
        Check("key creation fails", "1 trial-stopped-at-key 1 0 0 False 1 0", new Case { Arrange = delegate { trial_cng(1, 0); } });
        Check("public key export fails", "1 trial-stopped-at-key 1 1 0 False 1 0", new Case { Arrange = delegate { fake_fail(3); } });
        Check("listener unavailable: nothing announced", "1 trial-stopped-at-listener 1 1 0 False 1 0",
            new Case { Arrange = synthetic_refuse_bind });

        Guid other = Guid.NewGuid();
        Check("another VM with its own PoP", "1 trial-Refused-Approval 2 1 0 False 1 0", new Case { Accepted = other,
            Announced = delegate(Match line) { return Request(line, line.Groups[1].Value, other); } });
        Check("another VM with the expected VM's PoP", "1 trial-Refused-Target 2 1 0 False 1 0", new Case { Accepted = other });
        Check("another challenge", "1 trial-Refused-Approval 2 1 0 False 1 0", new Case {
            Announced = delegate(Match line) { return Request(line, Encode(new byte[32]), Vm); } });
        Check("VM paused after the announcement", "1 trial-Refused-Inventory 2 1 0 False 2 0", new Case {
            Announced = delegate(Match line) { ShowVm(9); return Request(line, line.Groups[1].Value, Vm); } });
        Check("malformed request", "1 trial-Malformed 2 1 0 False 1 0", new Case {
            Announced = delegate { return new byte[4600]; } });
        Expect("only the first peer was accepted", 1, synthetic_accepts());
        Check("signature fails", "1 trial-SignerFailed 2 1 1 False 2 0", new Case { Arrange = delegate { fake_fail(4); } });
    }

    private static void CheckLimits()
    {
        Check("no guest before the total limit", "1 trial-stopped-at-accept 2 1 0 False 1 0",
            new Case { TotalMilliseconds = 700, Announced = delegate { return null; } });
        Check("silent guest at the total limit", "1 trial-Stopped 2 1 0 False 1 0",
            new Case { TotalMilliseconds = 700, End = 1, Announced = delegate { return new byte[10]; } });

        // The real process is terminated here; the stand-in returns, so the blocked worker still holds everything.
        string first;
        string held = Run(new Case { SigningMilliseconds = 400, Arrange = delegate { fake_block(1); } }, out first);
        Expect("blocked signature: abandoned without an answer", "3 trial-abandoned 2 1 1 False 2", held.Substring(0, held.LastIndexOf(' ')));
        fake_block(0);
        for (int i = 0; i < 1000 && (synthetic_open() != 0 || fake_open_handles() != 0); i++) Thread.Sleep(5);
        Expect("blocked signature: a late one is not sent", 0, synthetic_sent(new byte[65536]));

        // Last: the failure flag lasts for the rest of the process.
        Check("failed key release is not reported as success", "1 trial-release-failed 2 1 1 True 2 0",
            new Case { Arrange = delegate { trial_cng(0, 1); } });
    }

    public static int Main()
    {
        CheckAnswer();
        CheckRefusals();
        CheckLimits();
        Report.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
