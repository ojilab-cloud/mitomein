using System.Collections.Generic;
using System.Collections.ObjectModel;

// The step that was running when the trial ended.
internal enum TrialStage
{
    Artifact, Preflight, Place, Register, Restrict, Enable, Start, Observe, Connect, Key, Stop,
    Recheck, RemoveService, RemoveFiles, Completed,
}

internal enum TrialItem { Service, Directory, Process, Profile, LogonRight }

// What is there now, as last observed. For LogonRight, Present means that its holders changed.
// Process is any process of the service that this run made, whoever started it.
internal enum Residue { Unknown, None, Present }

// What a person has to do about it. Cleanup is for something this run made, and only if the process
// is known to be gone. Investigate is for something whose state or origin is not established, or
// that may be in use: it must not be deleted on this evidence.
internal enum ManualAction { Investigate, None, Cleanup }

internal sealed class ItemReport
{
    public readonly TrialItem Item;
    public readonly Residue Residue;
    public readonly ManualAction Action;

    public ItemReport(TrialItem item, Residue residue, ManualAction action)
    {
        Item = item;
        Residue = residue;
        Action = action;
    }
}

// Fixed values only: no path, account, SID or exception text.
internal sealed class TrialReport
{
    public readonly TrialStage Stage;
    // False promises that no call that could change the host was made.
    public readonly bool ChangeAttempted;
    // The service started, stayed up, and stopped with exit code 0. Says nothing about cleanup.
    public readonly bool ServicePassed;
    // From the last STOPPED status after our start succeeded. Null if there was none, or once the
    // service was seen running in a process that is not known to be from that start.
    public readonly uint? ExitCode, SpecificExitCode;
    public readonly ReadOnlyCollection<ItemReport> Items;
    // Judged apart from the service: neither of the two results says anything about the other.
    public readonly KeyTrialResult Key;

    public TrialReport(TrialStage stage, bool changeAttempted, bool servicePassed, uint? exitCode,
        uint? specificExitCode, IList<ItemReport> items, KeyTrialResult key)
    {
        Stage = stage;
        ChangeAttempted = changeAttempted;
        ServicePassed = servicePassed;
        ExitCode = exitCode;
        SpecificExitCode = specificExitCode;
        Items = new List<ItemReport>(items).AsReadOnly();
        Key = key;
    }

    public bool ManualActionRequired
    {
        get
        {
            foreach (ItemReport item in Items) if (item.Action != ManualAction.None) return true;
            return Key.MayRemain;
        }
    }
}
