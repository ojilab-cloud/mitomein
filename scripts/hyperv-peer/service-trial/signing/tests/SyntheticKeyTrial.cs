using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

// Stands in for the key part of the trial, machine-key-trial, which has its own checks. Only the
// types and the call that the trial uses are the same. The key is the public example in fake-cng.c.
internal static class MachineKeyTrialTarget
{
    public const string KeyName = "Mitomein.Trial.MachineKey.56c963c5-9265-43ab-9d53-6b2ef209d3cc";
    public const string ServiceSid = "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820";
}

internal enum ServiceKeyVerdict { Unknown, Passed, DifferentKey, Failed }
internal enum KeyTrialStage { Caller, Provider, Create, Protect, Finalize, Inspect, Reopen, Use, Delete, Completed }
internal enum KeyReopen { NotAttempted, Same, Different, Altered, Denied, Failed }

internal sealed class MachineKeyTrialReport
{
    public readonly KeyTrialStage Stage;
    public readonly string Check;
    public readonly int Status;
    public readonly KeyReopen Reopen;
    public readonly bool UseStarted;
    public readonly ServiceKeyVerdict Service;
    public readonly bool CreateAttempted, MayRemain;
    public readonly int? ReopenStatus, DeleteStatus, AbsenceStatus;
    public readonly string RefusedDescriptor;
    public readonly bool ReleaseFailed;

    public MachineKeyTrialReport(KeyTrialStage stage, bool useStarted, ServiceKeyVerdict service, bool mayRemain, int? deleteStatus)
    {
        Stage = stage;
        Check = stage == KeyTrialStage.Completed ? null : "Made\\up check";
        Status = 0;
        Reopen = useStarted ? KeyReopen.Denied : KeyReopen.NotAttempted;
        UseStarted = useStarted;
        Service = service;
        CreateAttempted = stage != KeyTrialStage.Provider;
        MayRemain = mayRemain;
        ReopenStatus = null;
        DeleteStatus = deleteStatus;
        AbsenceStatus = deleteStatus == 0 ? unchecked((int)0x80090016) : (int?)null;
        RefusedDescriptor = "O:S-1-5-21-1-2-3-500";
        ReleaseFailed = false;
    }

    public bool Passed
    {
        get { return Stage == KeyTrialStage.Completed && Service == ServiceKeyVerdict.Passed && !MayRemain && !ReleaseFailed; }
    }
}

internal static class MachineKeyTrial
{
    [DllImport("fake")] private static extern int key_create([Out] byte[] point);
    [DllImport("fake")] private static extern int key_delete();
    [DllImport("fake")] private static extern int key_result();

    public static MachineKeyTrialReport Run(Func<string, byte[], ServiceKeyVerdict> use)
    {
        byte[] point = new byte[65];
        int created = key_create(point);
        if (created == 0) return new MachineKeyTrialReport(KeyTrialStage.Provider, false, ServiceKeyVerdict.Unknown, false, null);
        if (created < 0) return new MachineKeyTrialReport(KeyTrialStage.Finalize, false, ServiceKeyVerdict.Unknown, true, null);
        string fingerprint;
        using (SHA256 sha = SHA256.Create())
            fingerprint = BitConverter.ToString(sha.ComputeHash(point)).Replace("-", "").ToLowerInvariant();
        ServiceKeyVerdict verdict = use(fingerprint, point);
        if (key_result() == 1) throw new InvalidOperationException();
        if (key_result() == 2) return null;
        // Only with a released key of our own.
        if (verdict == ServiceKeyVerdict.Unknown || verdict == ServiceKeyVerdict.DifferentKey)
            return new MachineKeyTrialReport(KeyTrialStage.Use, true, verdict, true, null);
        bool deleted = key_delete() != 0;
        return new MachineKeyTrialReport(!deleted ? KeyTrialStage.Delete
            : verdict == ServiceKeyVerdict.Passed ? KeyTrialStage.Completed : KeyTrialStage.Use, true, verdict, !deleted, deleted ? 0 : -1);
    }
}
