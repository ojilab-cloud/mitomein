using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

// Runs the unchanged placement code against the synthetic file system of fake-files.c.
internal static class PlacementChecks
{
    private const string ProtectedParent = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICIIO;GA;;;CO)(A;;0x1200a9;;;BU)";
    private const string WritableParent = "O:BAD:P(A;;FA;;;BA)(A;;0x1301bf;;;BU)";
    private const uint ReadData = 1, WriteData = 2, Execute = 0x20, DeleteRight = 0x10000;
    private const uint ShareRead = 1, ShareReadDelete = 5, ShareAll = 7;
    private const int OurFolder = 1, OurFile = 2, Foreign = 4;
    private const int Overwrite = 2, Replace = 3, MoveFolder = 9, Rename = 10, LastAction = 12;
    private static readonly byte[] Content = { 77, 90, 1, 2, 3 };
    private static int failures;

    [DllImport("fake")] private static extern void fake_reset(byte[] security, int size, string folder);
    [DllImport("fake")] private static extern void fake_plan(int fault, int at, int action);
    [DllImport("fake")] private static extern void fake_short_io();
    [DllImport("fake")] private static extern void fake_deny_relative();
    [DllImport("fake")] private static extern void fake_redirect_parent(int moved);
    [DllImport("fake")] private static extern int fake_reader_seen();
    [DllImport("fake")] private static extern void fake_add_existing(int kind);
    [DllImport("fake")] private static extern int fake_act(int action);
    [DllImport("fake")] private static extern int fake_calls();
    [DllImport("fake")] private static extern int fake_violations();
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int fake_left();
    [DllImport("fake")] private static extern IntPtr fake_outsider(int file, uint access, uint share);
    [DllImport("fake", EntryPoint = "CloseHandle")] private static extern int CloseOutsider(IntPtr handle);

    private static void Check(string name, bool passed)
    {
        if (!passed) failures++;
        Console.WriteLine((passed ? "ok   " : "FAIL ") + name);
    }

    private static void Reset(string parent = ProtectedParent, string folder = "plain")
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(parent);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        fake_reset(bytes, bytes.Length, folder);
    }

    private static bool Refuses(Action action)
    {
        try { action(); return false; }
        catch (Exception) { return true; }
    }

    // Can an outsider open our file or folder like this right now?
    private static bool Opens(int file, uint access, uint share)
    {
        IntPtr handle = fake_outsider(file, access, share);
        if (handle == IntPtr.Zero) return false;
        CloseOutsider(handle);
        return true;
    }

    private static bool Clean() { return fake_open_handles() == 0 && fake_violations() == 0; }

    // Runs body with a directory whose file is complete, then releases everything.
    private static void Placed(Action<TrialPlacement, ITrialDirectory> body)
    {
        using (TrialPlacement placement = new TrialPlacement())
        {
            ITrialDirectory directory;
            TrialPolicy.Require(placement.CreateDirectory(out directory) == Creation.Created);
            using (directory)
            {
                directory.WriteNewExecutable(Content);
                body(placement, directory);
            }
        }
    }

    private static void Normal()
    {
        Reset();
        Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
        {
            TrialPolicy.RequirePlacement(directory.Read(), Content);
            Check("the fixed path is reported and present", placement.FindDirectory() == Presence.Present
                && directory.ExecutablePath == @"C:\Program Files\MitomeinHyperVTrial418dc0f1\ServiceHost.exe");
            Check("a reader cannot observe a partial executable", fake_reader_seen() == 0);
            Check("a reader and the image loader can open the file",
                Opens(1, ReadData, ShareRead) && Opens(1, Execute | ReadData, ShareReadDelete));
            Check("the directory can be listed only by those who share its deletion",
                Opens(0, ReadData, ShareReadDelete) && !Opens(0, ReadData, ShareRead));
            Check("nobody can open the file for writing, or either for deletion",
                !Opens(1, WriteData, ShareAll) && !Opens(1, DeleteRight, ShareAll) && !Opens(0, DeleteRight, ShareAll));
            Check("a second write is refused", Refuses(delegate { directory.WriteNewExecutable(Content); }));
            directory.Delete();
            Check("the file and the directory are gone", fake_left() == 0 && placement.FindDirectory() == Presence.Absent);
            Check("a second deletion is refused", Refuses(directory.Delete));
        });
        Check("a normal run leaves no handle", Clean());

        Reset();
        Placed(delegate { });
        Check("without Delete everything stays", fake_left() == (OurFolder | OurFile) && Clean());
    }

    private static void Existing()
    {
        for (int kind = 0; kind < 3; kind++)
        {
            Reset();
            fake_add_existing(kind);
            using (TrialPlacement placement = new TrialPlacement())
            {
                ITrialDirectory directory;
                Check("an existing " + new[] { "directory", "file", "link" }[kind] + " is left alone",
                    placement.FindDirectory() == Presence.Present
                    && placement.CreateDirectory(out directory) == Creation.Exists && directory == null && fake_left() == Foreign);
            }
            Check("  and no handle is left", Clean());
        }
    }

    private static void Parent()
    {
        Reset();
        using (TrialPlacement placement = new TrialPlacement())
        {
            ITrialDirectory directory;
            fake_deny_relative();
            Check("access denied proves neither absence nor collision", placement.FindDirectory() == Presence.Unknown
                && placement.CreateDirectory(out directory) == Creation.Unknown && directory == null && fake_left() == 0);
        }
        for (int moved = 0; moved < 2; moved++)
        {
            Reset();
            using (TrialPlacement placement = new TrialPlacement())
            {
                ITrialDirectory directory;
                fake_redirect_parent(moved);
                Check("a parent that " + (moved == 0 ? "became a reparse point" : "was moved") + " cannot authorize placement",
                    Refuses(delegate { placement.FindDirectory(); }) && Refuses(delegate { placement.ReadParentDescriptor(); })
                    && placement.CreateDirectory(out directory) == Creation.Refused && fake_left() == 0);
            }
        }
        Reset(WritableParent);
        using (TrialPlacement placement = new TrialPlacement())
        {
            ITrialDirectory directory;
            Check("a parent that users can change is refused", placement.CreateDirectory(out directory) == Creation.Refused
                && directory == null && fake_left() == 0);
        }
        Reset(ProtectedParent, "junction");
        Check("a parent behind a link is refused", Refuses(delegate { new TrialPlacement(); }) && Clean());
        Reset(ProtectedParent, "elsewhere");
        Check("Program Files on another drive is refused", Refuses(delegate { new TrialPlacement(); }) && Clean());
    }

    // The state is wrong before Read and Delete begin.
    private static void Altered()
    {
        string[] names = { "an extra file", "", "", "a changed file ACL", "a changed directory ACL", "a hard link",
            "a file reparse point", "a directory reparse point", "", "", "a changed parent ACL", "",
            "an appended byte", "an inheriting file ACL", "a different file owner", "an unavailable file ID" };
        for (int action = 1; action <= names.Length; action++)
        {
            if (names[action - 1] == "") continue;
            Reset();
            Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
            {
                fake_act(action);
                int before = fake_left();
                Check(names[action - 1] + " is refused and nothing is deleted",
                    Refuses(delegate { TrialPolicy.RequirePlacement(directory.Read(), Content); })
                    && Refuses(directory.Delete) && fake_left() == before);
            });
            Check("  and no handle is left", Clean());
        }
        foreach (int action in new[] { Overwrite, Replace, MoveFolder, Rename })
        {
            Reset();
            Placed(delegate { Check("outside action " + action + " is prevented while held", fake_act(action) == 0); });
        }
    }

    private static void InUse()
    {
        Reset();
        Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
        {
            IntPtr reader = fake_outsider(1, ReadData, ShareRead);
            Check("a reader that does not share deletion keeps everything",
                Refuses(directory.Delete) && fake_left() == (OurFolder | OurFile));
            CloseOutsider(reader);
        });
        Reset();
        Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
        {
            IntPtr reader = fake_outsider(1, ReadData, ShareAll);
            Check("a reader that shares deletion keeps the directory", Refuses(directory.Delete) && (fake_left() & OurFolder) != 0);
            CloseOutsider(reader);
        });
        Reset();
        Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
        {
            fake_act(12);
            Check("a running image keeps everything", Refuses(directory.Delete) && fake_left() == (OurFolder | OurFile));
        });
        Reset();
        Check("an incomplete write is refused", Refuses(delegate
        {
            fake_short_io();
            Placed(delegate { });
        }) && Clean());
    }

    // Returns whether the whole run claimed success.
    private static bool Run()
    {
        return !Refuses(delegate { Placed(delegate(TrialPlacement placement, ITrialDirectory directory) { directory.Delete(); }); });
    }

    // One failing call, or one outside action, at every call of the whole run.
    private static void EveryPoint()
    {
        Reset();
        bool passed = Run();
        int calls = fake_calls();
        for (int at = 0; at < calls; at++)
        {
            Reset();
            fake_plan(at, -1, 0);
            bool succeeded = Run();
            // A directory without its file may remain, a file without its directory may not.
            passed &= !succeeded && Clean() && (fake_left() == 0 || (fake_left() & OurFolder) != 0);
        }
        Check("a failure of any of the " + calls + " calls is reported and leaks nothing", passed);

        // CloseHandle records a violation when something foreign or altered is deleted.
        for (int action = 1; action <= LastAction; action++)
        {
            passed = true;
            for (int at = 0; at < calls; at++)
            {
                Reset();
                fake_plan(-1, at, action);
                bool succeeded = Run();
                int left = fake_left();
                passed &= left >= 0 && Clean() && (!succeeded || left == 0);
                // Our handle keeps the directory in its place from its creation to its deletion.
                if (action == MoveFolder) passed &= (left & Foreign) == 0;
            }
            Check("outside action " + action + " at any call has nothing foreign or altered deleted, nor success claimed over a residue", passed);
        }

        // The guard is briefly open when the writer is exchanged for a reader.
        int replaced = 0;
        passed = true;
        for (int at = 0; at < calls; at++)
        {
            Reset();
            fake_plan(-1, at, Replace);
            Refuses(delegate { Placed(delegate(TrialPlacement placement, ITrialDirectory directory)
            {
                if ((fake_left() & Foreign) == 0) return;
                replaced++;
                passed &= Refuses(delegate { directory.Read(); });
            }); });
        }
        Check("a file replaced while it was being completed is refused", passed && replaced > 0);
    }

    private static int Main(string[] arguments)
    {
        Normal();
        Existing();
        Parent();
        Altered();
        InUse();
        EveryPoint();
        // The deliverable is a library: nothing in it can be started.
        Check("the placement has no entry point", System.Reflection.Assembly.LoadFrom(arguments[0]).EntryPoint == null);
        Console.WriteLine(failures == 0 ? "all placement checks passed" : failures + " placement checks failed");
        return failures == 0 ? 0 : 1;
    }
}
