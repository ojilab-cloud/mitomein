using System.Globalization;

// The step that was running at the first failure.
internal enum KeyTrialStage { Caller, Provider, Create, Protect, Finalize, Inspect, Reopen, Use, Delete, Completed }

// What a separate administrator handle, opened by name after finalization, showed.
// Denied: expected, because only the service may read the key. It confirms nothing by itself.
// Different: another key answers to the name, so nothing is deleted.
// Altered: the same key, but its stored protection is not the one that was set.
internal enum KeyReopen { NotAttempted, Same, Different, Altered, Denied, Failed }

// Fixed names, status codes and access masks only: no SID, account, key or exception text.
internal sealed class MachineKeyTrialReport
{
    public readonly KeyTrialStage Stage;
    // The refused property or call, and its native status. 0 means that the call worked but the
    // value was refused.
    public readonly string Check;
    public readonly int Status;
    public readonly KeyReopen Reopen;
    // False promises that the key was never lent, so that Service is only its initial value.
    public readonly bool UseStarted;
    // The only independent confirmation when Reopen is Denied.
    public readonly ServiceKeyVerdict Service;
    // False promises that no call that could make a key was made.
    public readonly bool CreateAttempted;
    // False only if the name was taken before us, or was seen absent after our deletion.
    public readonly bool MayRemain;
    // Null if the call was not made.
    public readonly int? ReopenStatus, DeleteStatus, AbsenceStatus;
    // The shape of a refused security descriptor, or null.
    public readonly string RefusedDescriptor;
    public readonly bool ReleaseFailed;

    public MachineKeyTrialReport(KeyTrialStage stage, string check, int status, KeyReopen reopen, bool useStarted,
        ServiceKeyVerdict service, bool createAttempted, bool mayRemain, int? reopenStatus, int? deleteStatus, int? absenceStatus,
        string refusedDescriptor, bool releaseFailed)
    {
        Stage = stage;
        Check = check;
        Status = status;
        Reopen = reopen;
        UseStarted = useStarted;
        Service = service;
        CreateAttempted = createAttempted;
        MayRemain = mayRemain;
        ReopenStatus = reopenStatus;
        DeleteStatus = deleteStatus;
        AbsenceStatus = absenceStatus;
        RefusedDescriptor = refusedDescriptor;
        ReleaseFailed = releaseFailed;
    }

    // Says nothing about whether the descriptor covered the very first write of the key.
    public bool Passed
    {
        get
        {
            return Stage == KeyTrialStage.Completed && Service == ServiceKeyVerdict.Passed && !MayRemain && !ReleaseFailed;
        }
    }

    public override string ToString()
    {
        return "stage=" + Stage + " check=" + (Check ?? "none") + " status=" + Hex(Status) + " reopen=" + Reopen
            + " reopenStatus=" + Hex(ReopenStatus) + " useStarted=" + UseStarted + " service=" + Service
            + " createAttempted=" + CreateAttempted + " mayRemain=" + MayRemain + " delete=" + Hex(DeleteStatus)
            + " absence=" + Hex(AbsenceStatus) + " refusedDescriptor=[" + (RefusedDescriptor ?? "none")
            + "] releaseFailed=" + ReleaseFailed + " initialProtection=unconfirmed passed=" + Passed;
    }

    private static string Hex(int? status)
    {
        return status.HasValue ? "0x" + status.Value.ToString("X8", CultureInfo.InvariantCulture) : "none";
    }
}
