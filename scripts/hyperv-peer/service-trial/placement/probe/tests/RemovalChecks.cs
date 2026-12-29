using System;
using System.IO;
using System.Runtime.InteropServices;

// Runs the unchanged probe on a synthetic file system.
internal static class RemovalChecks
{
    private const string Local = @"C:\Users\Trial\AppData\Local";
    private const int AddFile = 1, ReplaceFile = 2;
    private const int RefuseFile = 1, RefuseFolder = 2, IgnoreFolder = 3;
    private const uint Fixed = 3, Remote = 4, Folder = 0x10, Link = 0x410, PlainFile = 0x80;
    // The synthetic file system keeps the pointer.
    private static readonly IntPtr Temp = Marshal.StringToHGlobalAnsi(Local + @"\Temp");
    private static int failures;
    private static string text;

    [DllImport("fake")] private static extern void probe_reset(IntPtr path);
    [DllImport("fake")] private static extern void probe_parent(uint drive, uint attributes, int linked);
    [DllImport("fake")] private static extern void probe_mark(int which);
    [DllImport("fake")] private static extern void probe_folder_ids(int which);
    [DllImport("fake")] private static extern void probe_refuse_reopen(int at);
    [DllImport("fake")] private static extern void probe_tamper(int at, int which);
    [DllImport("fake")] private static extern int probe_opens();
    [DllImport("fake")] private static extern int probe_reopens();
    [DllImport("fake")] private static extern int probe_count(int foreign);
    [DllImport("fake")] private static extern void fake_plan(int fault, int at, int action);
    [DllImport("fake")] private static extern int fake_calls();
    [DllImport("fake")] private static extern int fake_violations();
    [DllImport("fake")] private static extern int fake_open_handles();

    private static void Check(string name, bool passed)
    {
        if (!passed) failures++;
        Console.WriteLine((passed ? "ok   " : "FAIL ") + name);
        if (!passed) Console.WriteLine(text);
    }

    private static int Run(string local = Local)
    {
        StringWriter output = new StringWriter();
        int code = RemovalProbe.Run(output, local);
        text = output.ToString();
        return code;
    }

    // The synthetic file system records a violation when something foreign is deleted or
    // anything but the parent is opened by its path.
    private static bool Clean() { return fake_open_handles() == 0 && fake_violations() == 0; }

    private static bool Ends(int code, int expected, string line, int left)
    {
        return code == expected && Clean() && probe_count(0) == left && text.EndsWith(line + Environment.NewLine);
    }

    private static void Parent()
    {
        bool passed = true;
        foreach (string local in new[] { null, "", @"\\server\share\Local", @"\\?\C:\Users\Trial\AppData\Local", @"C:\", @"C:\\x", "C:Local", "/home/trial" })
        {
            probe_reset(Temp);
            passed &= Ends(Run(local), 2, "stage=1 detail=1 error=-1 remains=0", 0) && fake_calls() == 0;
        }
        Check("an empty, UNC or otherwise unusual location is refused without any call", passed);

        probe_reset(Temp);
        probe_parent(Remote, Folder, 0);
        Check("a drive that is not fixed is refused before it is opened",
            Ends(Run(), 2, "stage=1 detail=2 error=-1 remains=0", 0) && probe_opens() == 0);

        passed = true;
        foreach (uint attributes in new[] { Link, PlainFile })
        {
            probe_reset(Temp);
            probe_parent(Fixed, attributes, 0);
            passed &= Ends(Run(), 2, "stage=1 detail=3 error=-1 remains=0", 0) && probe_opens() == 0;
        }
        Check("a Temp that is a link or a file is refused before it is opened", passed);

        probe_reset(Temp);
        probe_parent(Fixed, Folder, 1);
        Check("a Temp that became a link is refused once it is open", Ends(Run(), 2, "stage=1 detail=5 error=-1 remains=0", 0));
    }

    private static void Stages()
    {
        bool passed = true;
        for (int kind = 1; kind <= 2; kind++)
        {
            probe_reset(Temp);
            probe_folder_ids(kind);
            passed &= Ends(Run(), 1, "stage=2 detail=1 error=-1 remains=2", 1);
        }
        Check("a directory without a usable ID gets no file", passed);

        // Two calls each for reading only, for the directory and for the file.
        string[] expected = { "stage=5 detail=1", "stage=5 detail=2", "stage=7 detail=1", "stage=7 detail=2", "stage=8 detail=1", "stage=8 detail=2" };
        passed = true;
        for (int at = 0; at < expected.Length; at++)
        {
            probe_reset(Temp);
            probe_refuse_reopen(at);
            passed &= Ends(Run(), 1, expected[at] + " error=32 remains=2", 2);
        }
        Check("each refused exchange of rights has its own stage and keeps its error", passed);

        probe_reset(Temp);
        probe_mark(RefuseFile);
        Check("a refused deletion of the file leaves everything", Ends(Run(), 1, "stage=10 detail=0 error=5 remains=2", 2));
        probe_reset(Temp);
        probe_mark(RefuseFolder);
        Check("a refused deletion of the directory leaves the directory", Ends(Run(), 1, "stage=11 detail=0 error=5 remains=2", 1));
        probe_reset(Temp);
        probe_mark(IgnoreFolder);
        Check("a directory that is still there is no success", Ends(Run(), 1, "stage=12 detail=0 error=-1 remains=2", 1));
    }

    private static int Main()
    {
        probe_reset(Temp);
        Check("a normal run removes everything", Ends(Run(), 0, "stage=13 detail=0 error=0 remains=1", 0));
        int calls = fake_calls(), reopens = probe_reopens();
        Parent();
        Stages();

        bool passed = true;
        for (int at = 0; at < calls; at++)
        {
            probe_reset(Temp);
            fake_plan(at, -1, 0);
            int code = Run();
            passed &= Clean() && code != 0 && (code == 1 || probe_count(0) == 0);
        }
        Check("a failure of any of the " + calls + " calls is no success and leaks nothing", passed);
        Check("an unknown result of the last look is no success", text.EndsWith("stage=12 detail=0 error=-1 remains=0" + Environment.NewLine));

        for (int action = AddFile; action <= ReplaceFile; action++)
        {
            passed = true;
            int met = 0;
            for (int at = 0; at < reopens; at++)
            {
                probe_reset(Temp);
                probe_tamper(at, action);
                int code = Run();
                if (probe_count(1) == 0) continue;
                met++;
                passed &= Clean() && code == 1;
            }
            Check("outside action " + action + " has nothing foreign deleted (" + met + " times)", passed && met > 0);
        }

        Console.WriteLine(failures == 0 ? "all removal probe checks passed" : failures + " removal probe checks failed");
        return failures == 0 ? 0 : 1;
    }
}
