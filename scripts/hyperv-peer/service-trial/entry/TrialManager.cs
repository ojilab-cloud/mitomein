using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

// The directory of the executable is otherwise searched first, for every call of this assembly.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// The entry of the one trial. Started by hand from an elevated process; never elevates itself.
// Confirms how it was started, reads the approved artifact and runs the trial at most once.
// Writes fixed words and exit codes only, to the console and to the receipt: no path, account, SID
// or exception text.
internal static class TrialManager
{
    private enum Result { NotRun, Reported, Unknown }

    // Every other result is a ResultCode, and only after it has been written to the console.
    private const int Unknown = 40;

    // Part of what is approved with this executable. Spelled out, because the flow compares it
    // with TrialPolicy: a value taken from there would be compared with itself.
    private const string ApprovedPath = @"C:\Program Files\MitomeinHyperVTrial418dc0f1\ServiceHost.exe";

    /// <param name="args">Only the approved SHA-256 of the artifact, as 64 hexadecimal digits.</param>
    public static int Main(string[] args)
    {
        byte[] content, expectedSha256;
        ReceiptFile receipt = null;
        Refusal checking = Refusal.Argument;
        try
        {
            expectedSha256 = ParseSha256(args);
            checking = Refusal.Platform;
            StartConditions.RequirePlatform();
            checking = Refusal.Elevation;
            StartConditions.RequireElevation();
            checking = Refusal.Location;
            using (RunDirectory directory = RunDirectory.Open())
            {
                checking = Refusal.Environment;
                StartConditions.RequireEnvironment(directory.Path);
                checking = Refusal.Payload;
                content = directory.ReadPayload();
            }
            TrialPolicy.RequireArtifact(content, expectedSha256);
            // Tells a run that never reported from one that was never begun.
            checking = Refusal.Output;
            StartConditions.RequireConsole();
            // The console is shared with whoever started this. An interruption during the trial
            // would skip stopping and removing the service; the flow has its own time limits.
            Console.CancelKeyPress += delegate(object sender, ConsoleCancelEventArgs e) { e.Cancel = true; };
            receipt = ReceiptFile.Create();
            Console.Out.WriteLine("run=Starting");
            Console.Out.Flush();
        }
        catch (Exception)
        {
            if (receipt != null) receipt.Dispose(); // Stays empty, which the reader refuses.
            return Write(Result.NotRun, checking, null) ? ResultCode.Of(checking) : Unknown;
        }

        TrialReport report;
        int code;
        try
        {
            using (receipt)
            {
                report = TrialHost.Run(content, expectedSha256, ApprovedPath);
                code = ResultCode.Of(report);
                // Before the console, whose writes a selection of text can block.
                receipt.TryWrite(code, report.Key);
            }
        }
        catch (Exception)
        {
            Write(Result.Unknown, Refusal.None, null);
            return Unknown;
        }
        return Write(Result.Reported, Refusal.None, report) ? code : Unknown;
    }

    private static byte[] ParseSha256(string[] args)
    {
        TrialPolicy.Require(args.Length == 1 && args[0].Length == 64);
        byte[] hash = new byte[32];
        for (int i = 0; i < args[0].Length; i++)
        {
            int digit = "0123456789abcdef".IndexOf(char.ToLowerInvariant(args[0][i]));
            TrialPolicy.Require(digit >= 0);
            hash[i / 2] = (byte)(hash[i / 2] << 4 | digit);
        }
        return hash;
    }

    // Names every item in every case. Without a report nothing was looked at, so all is unknown.
    private static bool Write(Result result, Refusal refusal, TrialReport report)
    {
        try
        {
            StartConditions.RequireConsole();
            StringBuilder text = new StringBuilder();
            Add(text, "result", result);
            Add(text, "refused", refusal);
            Add(text, "stage", report == null ? "Unknown" : report.Stage.ToString());
            Add(text, "changeAttempted", report != null ? report.ChangeAttempted.ToString() : result == Result.NotRun ? "False" : "Unknown");
            Add(text, "servicePassed", report == null ? "Unknown" : report.ServicePassed.ToString());
            Add(text, "exitCode", Code(report, report == null ? null : report.ExitCode));
            Add(text, "specificExitCode", Code(report, report == null ? null : report.SpecificExitCode));
            // Before any run no key was used. Without a report of a run nothing is known.
            KeyTrialResult key = report != null ? report.Key
                : new KeyTrialResult(result == Result.NotRun ? KeyOutcome.NotAttempted : KeyOutcome.Unknown);
            Add(text, "key.outcome", key.Outcome);
            Add(text, "key.mayRemain", key.MayRemain);
            foreach (KeyValuePair<string, string> fact in key.Facts) Add(text, "key." + fact.Key, fact.Value);
            bool manual = key.MayRemain;
            foreach (TrialItem item in Enum.GetValues(typeof(TrialItem)))
            {
                ItemReport found = Find(report, item);
                Add(text, "residue." + item, found.Residue);
                Add(text, "action." + item, found.Action);
                manual |= found.Action != ManualAction.None;
            }
            Add(text, "manualActionRequired", manual);
            // Last, and only for a report: whatever lacks it has to be read as unknown.
            if (report != null) Add(text, "output", "Complete");
            Console.Out.Write(text.ToString());
            Console.Out.Flush();
            return true;
        }
        catch (Exception) { return false; }
    }

    private static ItemReport Find(TrialReport report, TrialItem item)
    {
        if (report != null) foreach (ItemReport found in report.Items) if (found.Item == item) return found;
        return new ItemReport(item, Residue.Unknown, ManualAction.Investigate);
    }

    private static string Code(TrialReport report, uint? code)
    {
        return report == null ? "Unknown" : code.HasValue ? "0x" + code.Value.ToString("X8") : "NotRecorded";
    }

    private static void Add(StringBuilder text, string name, object value)
    {
        text.Append(name).Append('=').Append(value).Append(Environment.NewLine);
    }
}
