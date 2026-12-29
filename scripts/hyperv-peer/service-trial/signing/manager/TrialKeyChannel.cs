using System;
using System.Collections.Generic;

// The only place that knows MachineKeyTrial, which creates and deletes the key. Translates between
// it and the flow without judging anew.
internal sealed class TrialKeyChannel : ITrialKeyChannel
{
    private readonly TrialPipeServer pipe;
    private bool runAttempted;

    private TrialKeyChannel(TrialPipeServer pipe) { this.pipe = pipe; }

    // The only way to a channel, and so to a key. The SID has three sources that have to agree: the
    // queries of this trial, the key, and what Windows derives from the name of the service.
    public static TrialKeyChannel Open(Func<TimeSpan> elapsed)
    {
        TrialPolicy.Require(HostPreflight.ServiceSid == MachineKeyTrialTarget.ServiceSid
            && HostQueries.DeriveServiceSid(HyperVHostSetupPolicy.ServiceName) == MachineKeyTrialTarget.ServiceSid);
        return new TrialKeyChannel(TrialPipeServer.Create(elapsed));
    }

    public void Accept(ITrialProcess process) { pipe.Accept(process); }
    public void Dispose() { pipe.Dispose(); }

    public KeyTrialResult Run()
    {
        // Nothing of a second call would use a key, but the first one did.
        if (runAttempted) return new KeyTrialResult(KeyOutcome.Unknown);
        runAttempted = true;
        MachineKeyTrialReport report;
        try
        {
            report = MachineKeyTrial.Run(delegate(string fingerprint, byte[] point) {
                return Verdict(TrialKeyExchange.Ask(pipe, fingerprint, point)); });
        }
        // No report, so nothing says whether a key was created or is left.
        catch (Exception) { report = null; }
        if (report == null) return new KeyTrialResult(KeyOutcome.Unknown);

        KeyOutcome outcome = report.Passed ? KeyOutcome.Passed
            : !report.MayRemain ? KeyOutcome.Failed
            : report.Service == ServiceKeyVerdict.Passed ? KeyOutcome.SignedMayRemain : KeyOutcome.FailedMayRemain;
        // RefusedDescriptor is left out because it names accounts.
        return new KeyTrialResult(outcome,
            Fact("stage", report.Stage), Fact("check", Word(report.Check)), Fact("status", Code(report.Status)),
            Fact("reopen", report.Reopen), Fact("reopenStatus", Code(report.ReopenStatus)),
            Fact("useStarted", report.UseStarted), Fact("service", report.Service),
            Fact("createAttempted", report.CreateAttempted), Fact("deleteStatus", Code(report.DeleteStatus)),
            Fact("absenceStatus", Code(report.AbsenceStatus)), Fact("releaseFailed", report.ReleaseFailed),
            Fact("initialProtection", "unconfirmed"));
    }

    private static ServiceKeyVerdict Verdict(TrialReplyStatus status)
    {
        switch (status)
        {
            case TrialReplyStatus.Signed: return ServiceKeyVerdict.Passed;
            case TrialReplyStatus.DifferentKey: return ServiceKeyVerdict.DifferentKey;
            case TrialReplyStatus.Refused: return ServiceKeyVerdict.Failed;
            default: return ServiceKeyVerdict.Unknown;
        }
    }

    private static KeyValuePair<string, string> Fact(string name, object value)
    {
        return new KeyValuePair<string, string>(name, value.ToString());
    }

    private static string Code(int? status) { return status.HasValue ? "0x" + status.Value.ToString("X8") : "NotRecorded"; }

    // The output promises fixed words. Anything else must not reach the console.
    private static string Word(string text)
    {
        if (string.IsNullOrEmpty(text)) return "None";
        if (text.Length > 64) return "Other";
        foreach (char c in text) if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9')) return "Other";
        return text;
    }
}
