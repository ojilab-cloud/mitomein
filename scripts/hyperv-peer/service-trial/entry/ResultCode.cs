using System;

// The condition that was being checked when the start was refused.
internal enum Refusal { None, Argument, Platform, Elevation, Location, Environment, Payload, Output }

// The result as an exit code, for a starter that cannot read the console.
// See docs/contracts/hyperv-peer/service-trial.html#manager-exit-code.
// Every number is spelled out: the order of an enum may change, this format may not.
internal static class ResultCode
{
    private const int Marker = 0x53000000, NotRun = 13 << 20, ChangeAttempted = 1 << 19, ServicePassed = 1 << 18;
    private const int StageShift = 20, RefusalShift = 15, KeyShift = 15;

    public static int Of(Refusal refusal) { return Marker | NotRun | Number(refusal) << RefusalShift; }

    // Throws for a report that the format cannot express: no value may stand for something else.
    public static int Of(TrialReport report)
    {
        TrialPolicy.Require(report.Items.Count == 5 && Fits(report.Stage, report.Key.Outcome));
        return Marker | Number(report.Stage) << StageShift
            | (report.ChangeAttempted ? ChangeAttempted : 0) | (report.ServicePassed ? ServicePassed : 0)
            | Number(report.Key.Outcome) << KeyShift
            | Number(report, TrialItem.Service) | Number(report, TrialItem.Directory) << 3
            | Number(report, TrialItem.Process) << 6 | Number(report, TrialItem.Profile) << 9
            | Number(report, TrialItem.LogonRight) << 12;
    }

    // A key is used in one stage only, and what is removed afterwards requires that it passed.
    private static bool Fits(TrialStage stage, KeyOutcome key)
    {
        switch (stage)
        {
            case TrialStage.Key: return key != KeyOutcome.NotAttempted && key != KeyOutcome.Passed;
            case TrialStage.Stop: return key != KeyOutcome.NotAttempted;
            case TrialStage.Recheck:
            case TrialStage.RemoveService:
            case TrialStage.RemoveFiles:
            case TrialStage.Completed: return key == KeyOutcome.Passed;
            default: return key == KeyOutcome.NotAttempted;
        }
    }

    private static int Number(KeyOutcome key)
    {
        switch (key)
        {
            case KeyOutcome.NotAttempted: return 0;
            case KeyOutcome.Passed: return 1;
            case KeyOutcome.Failed: return 2;
            case KeyOutcome.FailedMayRemain: return 3;
            case KeyOutcome.SignedMayRemain: return 4;
            case KeyOutcome.Unknown: return 5;
            default: throw new InvalidOperationException();
        }
    }

    private static int Number(Refusal refusal)
    {
        switch (refusal)
        {
            case Refusal.Argument: return 1;
            case Refusal.Platform: return 2;
            case Refusal.Elevation: return 3;
            case Refusal.Location: return 4;
            case Refusal.Environment: return 5;
            case Refusal.Payload: return 6;
            case Refusal.Output: return 7;
            default: throw new InvalidOperationException();
        }
    }

    private static int Number(TrialStage stage)
    {
        switch (stage)
        {
            case TrialStage.Artifact: return 0;
            case TrialStage.Preflight: return 1;
            case TrialStage.Place: return 2;
            case TrialStage.Register: return 3;
            case TrialStage.Restrict: return 4;
            case TrialStage.Enable: return 5;
            case TrialStage.Start: return 6;
            case TrialStage.Observe: return 7;
            case TrialStage.Stop: return 8;
            case TrialStage.Recheck: return 9;
            case TrialStage.RemoveService: return 10;
            case TrialStage.RemoveFiles: return 11;
            case TrialStage.Completed: return 12;
            case TrialStage.Connect: return 14; // 13 is NotRun.
            case TrialStage.Key: return 15;
            default: throw new InvalidOperationException();
        }
    }

    private static int Number(TrialReport report, TrialItem item)
    {
        foreach (ItemReport found in report.Items)
        {
            if (found.Item != item) continue;
            if (found.Residue == Residue.Unknown && found.Action == ManualAction.Investigate) return 0;
            if (found.Residue == Residue.None && found.Action == ManualAction.None) return 1;
            if (found.Residue == Residue.Present && found.Action == ManualAction.Investigate) return 2;
            if (found.Residue == Residue.Present && found.Action == ManualAction.Cleanup) return 3;
            break;
        }
        throw new InvalidOperationException();
    }
}
