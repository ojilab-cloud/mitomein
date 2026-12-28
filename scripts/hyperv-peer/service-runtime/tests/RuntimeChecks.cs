using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

// Drives the real SCM and CNG declarations against fake-windows.c, and token parsing and
// policy with synthetic tokens. No result here is evidence about a Windows host.
internal static class RuntimeChecks
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Scenario
    {
        public uint OpenStatus, PropertyStatus, PropertyValue, PropertySize, FreeStatus;
        public uint StopWhen, BlockOpenMs, RejectState;
    }
    private const uint StopOnRunning = 1, StopOnOpen = 2, StopOnFree = 3;

    [DllImport("fake")] private static extern void fake_reset(ref Scenario scenario);
    [DllImport("fake")] private static extern IntPtr fake_events();
    [DllImport("fake")] private static extern void fake_abandon();

    private static int failures;

    private static void Expect(string name, object expected, object actual)
    {
        bool passed = Equals(expected, actual);
        if (!passed) failures++;
        Console.WriteLine("{0} {1}{2}", passed ? "ok  " : "FAIL", name,
            passed ? "" : string.Format("\n  expected: {0}\n  actual:   {1}", expected, actual));
    }

    private static Scenario Healthy()
    {
        return new Scenario { PropertyValue = 1, PropertySize = 4, StopWhen = StopOnFree };
    }

    private static string Drive(Scenario scenario, Func<uint> identity, Func<CancellationToken, ServiceLifecycle.SigningWindow, uint> serve = null,
        int signingMilliseconds = 5000)
    {
        fake_reset(ref scenario);
        bool dispatched = ServiceHost.Dispatch(identity, serve ?? ServiceHost.WaitForStop, fake_abandon,
            TimeSpan.FromMilliseconds(400), TimeSpan.FromMilliseconds(400), TimeSpan.FromMilliseconds(signingMilliseconds));
        string events = Marshal.PtrToStringAnsi(fake_events()).Trim();
        return dispatched ? events : "not-dispatched";
    }

    private static string Drive(Scenario scenario) { return Drive(scenario, delegate { return 0; }); }

    private static void CheckService()
    {
        Expect("requested stop after a confirmed provider", "starting running open read free stopping stopped:0:00000000",
            Drive(Healthy()));

        Expect("rejected identity never reaches RUNNING or CNG", "starting stopped:1066:e0980002",
            Drive(Healthy(), delegate { return StopCode.NotDedicatedAccount; }));
        Expect("identity exception ends the process", "starting abandoned",
            Drive(Healthy(), delegate { throw new InvalidOperationException(); }));

        Scenario s = Healthy(); s.RejectState = 4;
        Expect("no CNG when RUNNING is not accepted", "starting rejected stopped:1066:e0980022", Drive(s));

        s = Healthy(); s.StopWhen = 0; s.OpenStatus = 0x80090030;
        Expect("open failure stops without a release", "starting running open stopping stopped:1066:80090030", Drive(s));
        s = Healthy(); s.StopWhen = 0; s.PropertyStatus = 0x80090029;
        Expect("read failure still releases", "starting running open read free stopping stopped:1066:80090029", Drive(s));
        s = Healthy(); s.StopWhen = 0; s.PropertySize = 8;
        Expect("unexpected property size", "starting running open read free stopping stopped:1066:e0980012", Drive(s));
        foreach (uint value in new uint[] { 0, 2, 3 })
        {
            s = Healthy(); s.PropertyValue = value; // The requested stop must not hide the refusal.
            Expect("provider implementation " + value + " is refused",
                "starting running open read free stopping stopped:1066:e0980013", Drive(s));
        }
        s = Healthy(); s.PropertyValue = 0x11;
        Expect("hardware provider with an unrelated flag", "starting running open read free stopping stopped:0:00000000", Drive(s));
        s = Healthy(); s.StopWhen = 0; s.FreeStatus = 0x80090026;
        Expect("release failure is not success", "starting running open read free stopping stopped:1066:80090026", Drive(s));

        s = Healthy(); s.StopWhen = StopOnOpen; s.BlockOpenMs = 100;
        Expect("stop waits for the provider release", "starting running open stopping read free stopped:0:00000000", Drive(s));
        s = Healthy(); s.StopWhen = StopOnOpen; s.BlockOpenMs = 1500;
        Expect("stuck worker is never reported as STOPPED", "starting running open stopping abandoned", Drive(s));
        Thread.Sleep(1500); // Let the abandoned worker leave the fake before the next scenario.
        s = Healthy(); s.StopWhen = 0; s.BlockOpenMs = 1500;
        Expect("stuck provider does not stay RUNNING", "starting running open stopping abandoned", Drive(s));
        Thread.Sleep(1500);

        // The stop may land before or after the worker starts; both must end consistently.
        s = Healthy(); s.StopWhen = StopOnRunning;
        bool consistent = true;
        for (int i = 0; i < 200; i++)
        {
            string events = Drive(s);
            bool observed = events.Contains("free");
            consistent &= events.EndsWith(observed ? "stopped:0:00000000" : "stopped:1066:e0980011", StringComparison.Ordinal)
                && events.IndexOf("stopped", StringComparison.Ordinal) == events.LastIndexOf("stopped", StringComparison.Ordinal);
        }
        Expect("immediate stop reports success only when observed", true, consistent);
    }

    private static string Sign(ServiceLifecycle.SigningWindow window, Action during)
    {
        try { return window.Run(delegate { during(); return new byte[64]; }).Length == 64 ? "signed" : "invalid"; }
        catch (TimeoutException) { return "late"; }
        catch (InvalidOperationException) { return "refused"; }
    }

    // One service run whose work uses the window and then ends. Returns only after the work has
    // ended, even if the process was abandoned earlier.
    private static string Watch(int signingMilliseconds, Action<ServiceLifecycle.SigningWindow> work)
    {
        Scenario s = Healthy(); s.StopWhen = 0;
        using (ManualResetEvent ended = new ManualResetEvent(false))
        {
            string events = Drive(s, delegate { return 0; }, delegate(CancellationToken stop, ServiceLifecycle.SigningWindow window)
            {
                try { work(window); }
                finally { ended.Set(); }
                return StopCode.None;
            }, signingMilliseconds);
            if (!ended.WaitOne(5000)) throw new TimeoutException("The work did not end.");
            return events.Substring(events.LastIndexOf(' ') + 1);
        }
    }

    private static void CheckSigningWindow()
    {
        Action nothing = delegate { };
        const string workEnded = "stopped:1066:e0980021";
        string outcome = null, second = null;
        ServiceLifecycle.SigningWindow kept = null;
        Expect("signatures in turn, never in parallel", workEnded + " signed signed refused", Watch(5000, delegate(ServiceLifecycle.SigningWindow window)
        {
            outcome = Sign(window, nothing) + " " + Sign(window, delegate { second = Sign(window, nothing); });
            kept = window;
        }) + " " + outcome + " " + second);
        Expect("a window kept after the service ended", "refused", Sign(kept, nothing));

        Expect("late signature without a stop request", "abandoned late refused", Watch(50, delegate(ServiceLifecycle.SigningWindow window)
        {
            outcome = Sign(window, delegate { Thread.Sleep(400); }) + " " + Sign(window, nothing);
        }) + " " + outcome);

        // Completion and expiry around the same instant: exactly one of them may win.
        bool exclusive = true;
        int signed = 0;
        for (int i = 0; i < 400; i++)
        {
            int spin = 1900 + i % 200;
            string next = null;
            string end = Watch(2, delegate(ServiceLifecycle.SigningWindow window)
            {
                outcome = Sign(window, delegate
                {
                    Stopwatch busy = Stopwatch.StartNew();
                    while (busy.Elapsed.Ticks < spin * 10) { }
                });
                if (outcome == "late") next = Sign(window, nothing);
            });
            if (outcome == "signed") signed++;
            exclusive &= outcome == "signed" ? end == workEnded : outcome == "late" && next == "refused";
        }
        Expect("completion and expiry never both win", true, exclusive);
        Console.WriteLine("     race: {0} signed, {1} late", signed, 400 - signed);

        // The stop limit passes before the signing limit; the signature must still be discarded.
        string abandoned = null;
        ManualResetEvent release = new ManualResetEvent(false), ended = new ManualResetEvent(false);
        Scenario s = Healthy(); s.StopWhen = StopOnFree;
        Expect("signature outliving the stop limit", "starting running open read free stopping abandoned",
            Drive(s, delegate { return 0; }, delegate(CancellationToken stop, ServiceLifecycle.SigningWindow signing)
            {
                abandoned = Sign(signing, delegate { release.WaitOne(); });
                ended.Set();
                return StopCode.None;
            }));
        release.Set();
        ended.WaitOne(5000);
        Expect("signature outliving the stop limit is discarded", "late", abandoned);
    }

    private static readonly SecurityIdentifier Service = new SecurityIdentifier("S-1-5-80-1-2-3-4-5");

    private static uint Evaluate(string user, string group, long privilege)
    {
        return ServiceIdentity.Evaluate(Service, new TokenFacts(new SecurityIdentifier(user),
            new[] { new SecurityIdentifier("S-1-1-0"), new SecurityIdentifier("S-1-5-32-545"), new SecurityIdentifier(group) },
            new long[] { 23, privilege }));
    }

    private static void CheckIdentityPolicy()
    {
        const string everyone = "S-1-1-0", service = "S-1-5-80-1-2-3-4-5";
        Expect("dedicated account", StopCode.None, Evaluate(service, "S-1-5-6", 30));
        foreach (string user in new[] { "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-21-1-2-3-1001", "S-1-5-80-5-4-3-2-1" })
            Expect("other user " + user, StopCode.NotDedicatedAccount, Evaluate(user, service, 30));
        foreach (string group in new[] { "S-1-5-32-544", "S-1-5-32-578", "S-1-5-32-551", "S-1-5-21-1-2-3-512", "S-1-5-18" })
            Expect("forbidden group " + group, StopCode.ForbiddenGroup, Evaluate(service, group, 30));
        // Tcb, TakeOwnership, LoadDriver, Backup, Restore, Debug, and a LUID outside the known range.
        foreach (long privilege in new long[] { 7, 9, 10, 17, 18, 20, 1L << 32 | 23 })
            Expect("forbidden privilege " + privilege, StopCode.ForbiddenPrivilege, Evaluate(service, everyone, privilege));
        // AssignPrimaryToken and Impersonate, in the states a token reports them.
        foreach (long privilege in new long[] { 3, 29 })
            foreach (int attributes in new[] { 0, 2 }) // disabled, enabled
                Expect("forbidden privilege " + privilege + " with attributes " + attributes, StopCode.ForbiddenPrivilege,
                    ServiceIdentity.Evaluate(Service, new TokenFacts(Service, new SecurityIdentifier[0],
                        WithBuffer(16, delegate(IntPtr b)
                        {
                            Marshal.WriteInt32(b, 1);
                            Marshal.WriteInt64(b, 4, privilege);
                            Marshal.WriteInt32(b, 12, attributes);
                        }, ServiceIdentity.ParsePrivileges))));
    }

    private static T WithBuffer<T>(int length, Action<IntPtr> fill, Func<IntPtr, int, T> parse)
    {
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            for (int i = 0; i < length; i++) Marshal.WriteByte(buffer, i, 0);
            fill(buffer);
            return parse(buffer, length);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static void PutSid(IntPtr buffer, int pointerOffset, int sidOffset, string value)
    {
        SecurityIdentifier sid = new SecurityIdentifier(value);
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        Marshal.Copy(bytes, 0, IntPtr.Add(buffer, sidOffset), bytes.Length);
        Marshal.WriteIntPtr(buffer, pointerOffset, IntPtr.Add(buffer, sidOffset));
    }

    private static bool Malformed<T>(int length, Action<IntPtr> fill, Func<IntPtr, int, T> parse)
    {
        try { WithBuffer(length, fill, parse); return false; }
        catch (InvalidOperationException) { return true; }
    }

    private static void CheckTokenParsing()
    {
        Expect("token user", Service, WithBuffer(16 + 32, delegate(IntPtr b) { PutSid(b, 0, 16, Service.Value); },
            ServiceIdentity.ParseUser));
        Expect("token groups", "S-1-1-0 S-1-5-32-544", string.Join(" ", WithBuffer(40 + 12 + 16, delegate(IntPtr b)
        {
            Marshal.WriteInt32(b, 2);
            PutSid(b, 8, 40, "S-1-1-0");
            PutSid(b, 24, 52, "S-1-5-32-544");
        }, ServiceIdentity.ParseGroups)));
        Expect("token privileges", "23 29", string.Join(" ", WithBuffer(28, delegate(IntPtr b)
        {
            Marshal.WriteInt32(b, 2);
            Marshal.WriteInt64(b, 4, 23);
            Marshal.WriteInt64(b, 16, 29);
        }, ServiceIdentity.ParsePrivileges)));

        Expect("SID outside the buffer", true, Malformed(16 + 32, delegate(IntPtr b)
        { Marshal.WriteIntPtr(b, IntPtr.Add(b, 44)); }, ServiceIdentity.ParseUser));
        Expect("SID longer than the buffer", true, Malformed(16 + 32, delegate(IntPtr b)
        {
            PutSid(b, 0, 16, Service.Value);
            Marshal.WriteByte(b, 17, 15);
        }, ServiceIdentity.ParseUser));
        foreach (int count in new[] { -1, 3, int.MaxValue })
            Expect("privilege count " + count, true, Malformed(28, delegate(IntPtr b)
            { Marshal.WriteInt32(b, count); }, ServiceIdentity.ParsePrivileges));
    }

    // Inspects the built service, not its source: adding a key or signing import must fail here.
    private static void CheckImports(string path)
    {
        SortedSet<string> imports = new SortedSet<string>(StringComparer.Ordinal);
        const BindingFlags all = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
        foreach (Type type in Assembly.ReflectionOnlyLoadFrom(path).GetTypes())
            foreach (MethodInfo method in type.GetMethods(all))
                if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(method.Name);
        Expect("native imports of the built service",
            "CloseHandle GetCurrentProcess GetTokenInformation NCryptFreeObject NCryptGetProperty NCryptOpenStorageProvider "
            + "OpenProcessToken RegisterServiceCtrlHandlerExW SetServiceStatus StartServiceCtrlDispatcherW TerminateProcess",
            string.Join(" ", imports));
    }

    public static int Main(string[] args)
    {
        CheckImports(args[0]);
        CheckIdentityPolicy();
        CheckTokenParsing();
        CheckService();
        CheckSigningWindow();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
