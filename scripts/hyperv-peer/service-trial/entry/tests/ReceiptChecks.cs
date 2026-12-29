using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;

// Runs the built ReceiptReader.exe on the receipt that the manager left on the synthetic computer.
internal static class ReceiptChecks
{
    [DllImport("fake")] private static extern int receipt_size();
    [DllImport("fake")] private static extern void receipt_get([Out] byte[] content);
    [DllImport("fake")] private static extern void receipt_put(byte[] content, int length);
    [DllImport("fake")] private static extern void receipt_protect(byte[] security, int size);
    [DllImport("fake")] private static extern void receipt_change(int which);
    [DllImport("fake")] private static extern void receipt_hold();
    [DllImport("fake")] private static extern void receipt_release();
    [DllImport("fake")] private static extern void join_plan_files(int fault, int at, int action);
    [DllImport("fake")] private static extern int join_open_handles();
    [DllImport("fake")] private static extern int join_file_calls();

    public static MethodInfo Reader;
    private static readonly string[] States = { "Recovered 0", "Unbound 10", "NotRun 20", "Absent 30", "Incomplete 31", "Busy 32", "Invalid 33", "Argument 40" };

    public static int Size { get { return receipt_size(); } }

    public static string Content
    {
        get
        {
            byte[] content = new byte[receipt_size()];
            receipt_get(content);
            return Encoding.ASCII.GetString(content);
        }
        set { byte[] content = Encoding.ASCII.GetBytes(value); receipt_put(content, content.Length); }
    }

    // The state with the exit code, and the lines of the receipt that were printed.
    public static string Read(out string[] lines, params string[] args)
    {
        TextWriter console = Console.Out;
        StringWriter output = new StringWriter();
        int code;
        Console.SetOut(output);
        try { code = (int)Reader.Invoke(null, new object[] { args }); }
        finally { Console.SetOut(console); }
        string[] all = output.ToString().Split(new[] { Environment.NewLine }, StringSplitOptions.None);
        int count = all.Length;
        ManagerChecks.Expect("the reader ends its output", "receipt.end=Complete ", all[count - 2] + " " + all[count - 1]);
        string state = all[0].Substring("receipt.state=".Length) + " " + code;
        ManagerChecks.Expect("a known state: " + state, true, Array.IndexOf(States, state) >= 0);
        lines = new string[count - 3];
        Array.Copy(all, 1, lines, 0, lines.Length);
        ManagerChecks.Expect(state + ": details only from a valid receipt", code <= 10, lines.Length != 0);
        // Busy is the one state in which this check itself holds the file.
        ManagerChecks.Expect(state + ": open handles of the reader", state == "Busy 32" ? 1 : 0, join_open_handles());
        return state;
    }

    public static string Read(int code)
    {
        string[] lines;
        return Read(out lines, "0x" + code.ToString("X8"));
    }

    // After every run of the manager: the receipt must say what the console says, or not be usable.
    public static string CheckRun(string name, int code, IDictionary<string, string> console)
    {
        join_plan_files(-1, -1, 0);
        string[] lines;
        string state = Read(out lines, "0x" + code.ToString("X8"));
        if (code >> 20 == 0x53D) ManagerChecks.Expect(name + ": receipt", "NotRun 20", state);
        else if (code == 40) ManagerChecks.Expect(name + ": receipt is not taken for this run", false, state == "Recovered 0");
        else ManagerChecks.Expect(name + ": receipt", true, state == "Recovered 0" || state == "Incomplete 31");
        if (state != "Recovered 0") return state;

        ManagerChecks.Expect(name + ": code of the receipt", "exitCode=0x" + code.ToString("X8"), lines[0]);
        bool reported = console.ContainsKey("key.stage");
        foreach (string line in lines)
        {
            if (line == lines[0]) continue;
            string[] parts = line.Split('=');
            string shown;
            if (!console.TryGetValue(parts[0], out shown)) shown = reported ? "(missing)" : "NotReported";
            ManagerChecks.Expect(name + ": " + parts[0], shown, parts[1]);
        }
        ManagerChecks.Expect(name + ": all items", 16, lines.Length);
        // The launcher changes only the marker if it could not remove its own directory.
        ManagerChecks.Expect(name + ": with the other marker", state, Read(code + 0x01000000));
        return state;
    }

    private static void Refused(string name, string expected, int code, Action change)
    {
        ManagerChecks.FailedRun();
        ManagerChecks.Expect(name + ": usable before", "Recovered 0", Read(code));
        change();
        ManagerChecks.Expect(name, expected, Read(code));
    }

    private static void Protect(string sddl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        receipt_protect(bytes, bytes.Length);
    }

    public static void CheckReader()
    {
        // The case that this was made for: the exit code alone does not tell what happened to the key.
        int code = ManagerChecks.FailedRun();
        string good = Content;
        ManagerChecks.Expect("the whole receipt", "receipt=MitomeinTrialReceipt1 exitCode=0x53FD965B key.outcome=FailedMayRemain key.mayRemain=True "
            + "key.stage=Finalize key.check=Other key.status=0x00000000 key.reopen=NotAttempted key.reopenStatus=NotRecorded key.useStarted=False "
            + "key.service=Unknown key.createAttempted=True key.finalize=Failed key.deleteStatus=NotRecorded key.absenceStatus=NotRecorded "
            + "key.releaseFailed=False key.initialProtection=unconfirmed end=Complete ", good.Replace('\n', ' '));

        string[] names = { "no receipt", "a second link", "a link", "a directory", "too long", "a linked parent", "a parent that others can change" };
        for (int which = 0; which < names.Length; which++)
        {
            int change = which;
            Refused(names[which], which == 0 ? "Absent 30" : "Invalid 33", code, delegate { receipt_change(change); });
        }
        foreach (string sddl in new[] { "O:BUD:P(A;;FA;;;BA)", "O:BAD:P(A;;FA;;;BA)(A;;0x1301bf;;;BU)", "O:BAD:(A;;FA;;;BA)", "O:BA" })
            Refused("protection " + sddl, "Invalid 33", code, delegate { Protect(sddl); });
        Refused("held by the manager", "Busy 32", code, receipt_hold);
        receipt_release();
        ManagerChecks.Expect("released by the manager", "Recovered 0", Read(code));

        // Ended at any point of the writing.
        for (int length = 0; length < good.Length; length++)
        {
            Content = good.Substring(0, length);
            ManagerChecks.Expect("cut after " + length, length == 0 ? "Incomplete 31" : "Invalid 33", Read(code));
        }
        string[] lines = good.Split('\n');
        for (int i = 0; i < lines.Length - 1; i++)
        {
            string name = lines[i].Substring(0, lines[i].IndexOf('=') + 1);
            List<string> wrong = new List<string> { "", lines[i] + "\n" + lines[i] + "\n", lines[i] + "\r\n", " " + lines[i] + "\n",
                "other=" + lines[i].Substring(name.Length) + "\n" };
            foreach (string value in new[] { "", "x", "true", "0", "0x0", "0x0000000g", "0xabcdef00", @"C:\Users\name", "S-1-5-21-1-2-3-500", "NotReported", "\u007f" })
                wrong.Add(name + value + "\n");
            foreach (string text in wrong)
            {
                Content = good.Replace(lines[i] + "\n", text);
                ManagerChecks.Expect("line " + i + " as " + text.Trim(), "Invalid 33", Read(code));
            }
        }
        foreach (string[] change in new[] {
            // Allowed words that contradict each other or the exit code.
            new[] { "outcome=FailedMayRemain", "outcome=Failed" }, new[] { "mayRemain=True", "mayRemain=False" }, new[] { "stage=Finalize", "stage=Use" },
            new[] { "finalize=Failed", "finalize=Succeeded" }, new[] { "service=Unknown", "service=Passed" },
            new[] { "useStarted=False", "useStarted=True" }, new[] { "reopen=NotAttempted", "reopen=Same" },
            new[] { "deleteStatus=NotRecorded", "deleteStatus=0x00000000" },
            new[] { "absenceStatus=NotRecorded", "absenceStatus=0x80090016" },
            new[] { "createAttempted=True", "createAttempted=False" }, new[] { "0x53FD", "0x54FD" }, new[] { "0x53FD", "0x53DD" },
            new[] { "0x53FD965B", "0x53FD965A" }, new[] { "end=Complete\n", "end=Complete\n\n" }, new[] { "end=Complete\n", "end=Complete\nmore=1\n" } })
        {
            ManagerChecks.Expect("found once: " + change[0], 2, good.Split(new[] { change[0] }, StringSplitOptions.None).Length);
            Content = good.Replace(change[0], change[1]);
            ManagerChecks.Expect(change[0] + " as " + change[1].Trim(), "Invalid 33", Read(code));
        }

        Content = good.Replace("0x53FD965B", "0x53FE165B");
        ManagerChecks.Expect("an exit code with another result of the key", "Invalid 33", Read(0x53FE165B));

        Content = good;
        ManagerChecks.Expect("another run", "Invalid 33", Read(0x53CC9649));
        ManagerChecks.Expect("an unknown result", "Unbound 10", Read(40));
        ManagerChecks.Expect("not started by the launcher", "NotRun 20", Read(0x55100123));
        ManagerChecks.Expect("not begun by the manager", "NotRun 20", Read(0x54D78000));
        string[] none;
        foreach (string[] args in new[] { new string[0], new[] { "0x53FD965B", "0x53FD965B" }, new[] { "" }, new[] { "1409129051" }, new[] { "0x53fd965b" },
            new[] { "53FD965B" }, new[] { "0x00000000" }, new[] { "0x00000001" }, new[] { "0xC0000005" }, new[] { "0x52FD965B" }, new[] { @"C:\Users\receipt.txt" } })
            ManagerChecks.Expect("argument " + string.Join("|", args), "Argument 40", Read(out none, args));

        // Every file call of the reader fails once.
        int before = join_file_calls();
        Read(code);
        int calls = join_file_calls() - before;
        ManagerChecks.Expect("the reader asks for files", true, calls > 8);
        for (int at = 0; at < calls; at++)
        {
            join_plan_files(join_file_calls() + at, -1, 0);
            ManagerChecks.Expect("file call " + at + " of the reader", "Invalid 33", Read(code));
        }
        join_plan_files(-1, -1, 0);
        ManagerChecks.Expect("nothing was changed by the reader", good, Content);
    }
}
