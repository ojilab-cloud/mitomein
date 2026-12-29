using System;
using System.Runtime.InteropServices;
using System.Text;

// The directory of the executable is otherwise searched first, for every call of this assembly.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// The entry of the one trial. Started by hand from an elevated process; never elevates itself.
// Confirms how it was started, reads the approved artifact and runs the trial at most once.
// Writes fixed words and exit codes only: no path, account, SID or exception text.
internal static class TrialManager
{
    // The condition that was being checked when the start was refused.
    private enum Refusal { None, Argument, Platform, Elevation, Location, Environment, Payload, Output }

    private enum Result { NotRun, Reported, Unknown }

    // Not 1 or another code that the runtime or a shell could give for a reason of its own.
    private const int Clean = 0, ManualActionLeft = 10, NotRun = 20, Incomplete = 30, Unknown = 40;

    // Part of what is approved with this executable. Spelled out, because the flow compares it
    // with TrialPolicy: a value taken from there would be compared with itself.
    private const string ApprovedPath = @"C:\Program Files\MitomeinHyperVServiceTrial\ServiceHost.exe";

    /// <param name="args">Only the approved SHA-256 of the artifact, as 64 hexadecimal digits.</param>
    public static int Main(string[] args)
    {
        byte[] content, expectedSha256;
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
            Console.Out.WriteLine("run=Starting");
            Console.Out.Flush();
        }
        catch (Exception) { return Write(Result.NotRun, checking, null) ? NotRun : Unknown; }

        TrialReport report = null;
        try { report = TrialHost.Run(content, expectedSha256, ApprovedPath); }
        catch (Exception) { }
        if (!Write(report == null ? Result.Unknown : Result.Reported, Refusal.None, report) || report == null) return Unknown;
        if (report.Stage != TrialStage.Completed || !report.ServicePassed) return Incomplete;
        return report.ManualActionRequired ? ManualActionLeft : Clean;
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
            StringBuilder text = new StringBuilder();
            Add(text, "result", result);
            Add(text, "refused", refusal);
            Add(text, "stage", report == null ? "Unknown" : report.Stage.ToString());
            Add(text, "changeAttempted", report != null ? report.ChangeAttempted.ToString() : result == Result.NotRun ? "False" : "Unknown");
            Add(text, "servicePassed", report == null ? "Unknown" : report.ServicePassed.ToString());
            Add(text, "exitCode", Code(report, report == null ? null : report.ExitCode));
            Add(text, "specificExitCode", Code(report, report == null ? null : report.SpecificExitCode));
            bool manual = false;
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
