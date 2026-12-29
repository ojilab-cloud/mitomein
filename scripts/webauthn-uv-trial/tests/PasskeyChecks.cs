using System;
using System.IO;
using System.Runtime.InteropServices;

public static class PasskeyChecks
{
    private const string Trial = "mitomein-187-trial.localhost";
    // 32 bytes of 0xF8, as base64url. It contains characters that differ from plain base64.
    private const string Id = "-Pj4-Pj4-Pj4-Pj4-Pj4-Pj4-Pj4-Pj4-Pj4-Pj4-Pg";
    private const int Denied = unchecked((int)0x80070005);

    [DllImport("fake")] private static extern void fake_reset(byte[] rp, int entries, int removable, int api, int result, int keep);
    [DllImport("fake")] private static extern int fake_deletes();
    [DllImport("fake")] private static extern int fake_open_lists();
    [DllImport("fake")] private static extern IntPtr fake_asked();

    private static int failures;

    private static void Check(string name, string expected, int deletes, string[] args, string rp = Trial,
        int entries = 1, int removable = 1, int api = 9, int result = 0, int keep = 0)
    {
        byte[] text = new byte[128];
        System.Text.Encoding.Unicode.GetBytes(rp, 0, rp.Length, text, 0);
        fake_reset(text, entries, removable, api, result, keep);
        TextWriter console = Console.Out;
        StringWriter output = new StringWriter { NewLine = "|" };
        Console.SetOut(output);
        int exit;
        try { exit = TrialPasskey.Run(args); }
        finally { Console.SetOut(console); }
        string actual = exit + " " + output;
        bool asked = exit == 2 ? Marshal.PtrToStringUni(fake_asked()) != Trial : api < 4 || Marshal.PtrToStringUni(fake_asked()) == Trial;
        bool ok = actual == expected && fake_deletes() == deletes && fake_open_lists() == 0 && asked;
        if (!ok) failures++;
        Console.WriteLine("{0} {1}{2}", ok ? "ok  " : "FAIL", name, ok ? "" : ": " + actual);
    }

    public static int Main()
    {
        string[] list = { "--list" }, delete = { "--delete", Id, "--__" };
        Check("an empty list is a result", "0 trialPasskey=list api=9 count=0|", 0, list, entries: 0);
        Check("the trial key is listed", "0 trialPasskey=list api=9 count=1|id=" + Id + " user=--__ removable=True|", 0, list);
        Check("the only listed key is deleted and gone", "0 trialPasskey=deleted result=0x00000000 count=0|", 1, delete);
        Check("another ID is not deleted", "1 trialPasskey=refused:notTheOnlyListed count=1|", 0, new[] { "--delete", "AAAA", "--__" });
        Check("another trial user is not deleted", "1 trialPasskey=refused:notTheOnlyListed count=1|", 0, new[] { "--delete", Id, "AAAA" });
        Check("ID alone never authorizes deletion", "2 trialPasskey=usage|", 0, new[] { "--delete", Id });
        Check("an unlisted key is not deleted", "1 trialPasskey=refused:notTheOnlyListed count=0|", 0, delete, entries: 0);
        Check("nothing is deleted when two are listed", "1 trialPasskey=refused:notTheOnlyListed count=2|", 0, delete, entries: 2);
        Check("a key marked as not removable is left", "1 trialPasskey=refused:notTheOnlyListed count=1|", 0, delete, removable: 0);
        Check("another RP in the answer stops the deletion", "1 trialPasskey=failed:list=otherRp|", 0, delete, rp: "localhost");
        Check("another RP in the answer is not shown", "1 trialPasskey=failed:list=otherRp|", 0, list, rp: "example.com");
        Check("a refused deletion is reported", "1 trialPasskey=failed result=0x80070005 count=1|", 1, delete, result: Denied);
        Check("a claimed deletion that left the key is a failure", "1 trialPasskey=failed result=0x00000000 count=1|", 1, delete, keep: 1);
        Check("an API without these functions is refused", "1 trialPasskey=refused:api3|", 0, list, api: 3);
        Check("no arguments do nothing", "2 trialPasskey=usage|", 0, new string[0]);
        return failures == 0 ? 0 : 1;
    }
}
