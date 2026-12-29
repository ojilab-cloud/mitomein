using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;

// The directory of the executable is otherwise searched first, for every call of this assembly.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// Run by the ordinary caller after the launcher has ended. Reads the one receipt at its fixed place
// and prints it, or says why there is nothing to rely on. Needs no elevation and changes nothing.
internal static class ReceiptReader
{
    // The exit codes. Only Recovered is a success, and it is one of the recovery, not of the trial.
    private enum State { Recovered = 0, Unbound = 10, NotRun = 20, Absent = 30, Incomplete = 31, Busy = 32, Invalid = 33, Argument = 40 }

    private const int FileNotFound = 2, SharingViolation = 32;
    private const int UnknownResult = 40; // Of the launcher and of the manager.

    /// <param name="args">Only the exit code of the launcher, as 0x and eight upper-case digits.</param>
    public static int Main(string[] args)
    {
        StringBuilder text = new StringBuilder();
        State state;
        try { state = Read(args, text); }
        catch (Exception) { state = State.Invalid; }
        if (state != State.Recovered && state != State.Unbound) text.Length = 0;
        try
        {
            Console.Out.Write("receipt.state=" + state + Environment.NewLine + text + "receipt.end=Complete" + Environment.NewLine);
            Console.Out.Flush();
        }
        catch (Exception) { return (int)State.Invalid; }
        return (int)state;
    }

    private static State Read(string[] args, StringBuilder text)
    {
        if (args.Length != 1 || !TrialReceipt.IsStatus(args[0])) return State.Argument;
        int code = Convert.ToInt32(args[0], 16), marker = code >> 24;
        bool ofManager = marker == 0x53 || marker == 0x54;
        // The launcher did not start the manager, or the manager did not begin. What is there is older.
        if (marker == 0x55 || (ofManager && (code >> 20 & 15) == 13)) return State.NotRun;
        if (!ofManager && code != UnknownResult) return State.Argument;

        byte[] content;
        try { content = ReadFile(); }
        catch (Win32Exception error)
        {
            return error.NativeErrorCode == FileNotFound ? State.Absent
                : error.NativeErrorCode == SharingViolation ? State.Busy : State.Invalid;
        }
        // Made before the trial and never filled.
        if (content.Length == 0) return State.Incomplete;
        int written;
        foreach (string line in TrialReceipt.Read(content, out written)) text.Append(line).Append(Environment.NewLine);
        // 40 names no run. The content is genuine then, but it may be from an earlier one.
        if (code == UnknownResult) return State.Unbound;
        return (code & 0xFFFFFF) == (written & 0xFFFFFF) ? State.Recovered : State.Invalid;
    }

    // Trusts the place, not the name: only administrators can have written or replaced the file.
    private static byte[] ReadFile()
    {
        using (FileObject parent = FileObject.OpenDirectory(TrialPolicy.ParentPath))
        {
            FileFacts above = parent.ReadFacts();
            TrialPolicy.Require(above.IsDirectory && !above.IsReparsePoint && parent.ReadPath() == TrialPolicy.ParentPath);
            TrialPolicy.RequireFileDescriptor(parent.ReadDescriptor());
            string path = TrialPolicy.ParentPath + "\\" + TrialPolicy.ReceiptName;
            // Despite its name it opens files as well. Fails while the manager still holds the file.
            using (FileObject file = FileObject.OpenDirectory(path))
            {
                FileFacts facts = file.ReadFacts();
                TrialPolicy.Require(!facts.IsDirectory && !facts.IsReparsePoint && facts.Links == 1 && file.ReadPath() == path);
                byte[] descriptor = file.ReadDescriptor();
                TrialPolicy.RequireFileDescriptor(descriptor);
                // The file that the manager makes inherits nothing.
                TrialPolicy.Require((new RawSecurityDescriptor(descriptor, 0).ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0);
                TrialPolicy.Require(facts.Length <= TrialReceipt.MaximumLength);
                return facts.Length == 0 ? new byte[0] : file.ReadContent((int)facts.Length);
            }
        }
    }
}
