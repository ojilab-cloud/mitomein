using System;
using System.IO;
using System.Security.Principal;

// Offline checks with an invented logon and answer. No window and no Windows verification.
internal static class HelloLinkChecks
{
    private static int failures;

    private sealed class Trial
    {
        public int Reads, Asked, FailFrom = int.MaxValue, ChangeFrom = int.MaxValue, Exit = 0, Flags = 1;
        public long Now = 1000;
        public bool Throws;

        public LogonRefusal Read(out WindowsLogon logon)
        {
            Reads++;
            logon = Reads >= FailFrom ? null : new WindowsLogon(new SecurityIdentifier("S-1-5-21-1-2-3-1001"), 2,
                Reads >= ChangeFrom ? 12 : 11, 22, 33, 0, Flags);
            return logon == null ? LogonRefusal.State : LogonRefusal.None;
        }

        public int Ask(string[] args)
        {
            Asked++;
            Console.WriteLine("raw value");
            if (Throws) throw new InvalidOperationException("raw value");
            return args.Length == 1 && args[0] == "--local-verification-once" ? Exit : -1;
        }
    }

    private static void Case(string name, string expected, int asked, Action<Trial> change)
    {
        Trial t = new Trial();
        change(t);
        TextWriter original = Console.Out;
        StringWriter printed = new StringWriter();
        string report;
        bool ok;
        Console.SetOut(printed);
        try { ok = HelloLinkProbe.Run(t.Read, t.Ask, delegate { return t.Now; }, delegate { return TimeSpan.FromSeconds(t.Now); }, out report); }
        finally { Console.SetOut(original); }
        string actual = report + " asked=" + t.Asked + " " + ok + printed;
        expected = "helloLink=" + expected + " asked=" + asked + " " + expected.StartsWith("ok ", StringComparison.Ordinal);
        if (actual != expected) failures++;
        Console.WriteLine((actual == expected ? "ok   " : "FAIL ") + name + (actual == expected ? "" : ": expected " + expected + ", got " + actual));
    }

    public static int Main()
    {
        Case("one question, then reuse", "ok logon=None question=Verified confirm=None reuse=None end=Closed", 1, t => { });
        string[] answers = { "10 NoResult", "11 RequestFailed", "12 NotCompleted", "13 Declined", "14 Unavailable", "2 Unavailable", "-1 Unavailable" };
        foreach (string each in answers)
        {
            string[] pair = each.Split(' ');
            Case("exit " + each, "refused logon=None question=" + pair[1] + " confirm=NotVerified reuse=skipped end=Closed", 1, t => t.Exit = int.Parse(pair[0]));
        }
        Case("failed question", "refused logon=None question=Unavailable confirm=NotVerified reuse=skipped end=Closed", 1, t => t.Throws = true);
        Case("no logon at the start", "refused logon=State question=NotAsked confirm=skipped reuse=skipped end=skipped", 0, t => t.FailFrom = 1);
        Case("locked at the start", "refused logon=None question=NotAsked confirm=Logon reuse=skipped end=Closed", 0, t => t.Flags = 0);
        Case("no logon after the answer", "refused logon=State question=Verified confirm=Logon reuse=skipped end=Closed", 1, t => t.FailFrom = 3);
        Case("another logon after the answer", "refused logon=None question=Verified confirm=LogonChanged reuse=skipped end=Closed", 1, t => t.ChangeFrom = 3);
        Case("another logon at the first use", "refused logon=None question=Verified confirm=None reuse=LogonChanged end=Closed", 1, t => t.ChangeFrom = 4);
        Case("another logon at the second use", "refused logon=None question=Verified confirm=None reuse=LogonChanged end=Closed", 1, t => t.ChangeFrom = 5);
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
