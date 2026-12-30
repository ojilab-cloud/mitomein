using System;
using System.Collections.Generic;

// One supervised trial of the service: create, restrict, start once, one signature with a new key, stop, remove.
// Trial only; staged approvals still apply (docs/operations/hyperv-peer/index.html#setup-stages).
// The first failure ends the flow. Only a run without any failure deletes something, and only
// through the handles of what it created. The key has its own rules, behind ITrialKeyChannel.
internal sealed class ServiceTrial
{
    // Changed: made by this run, but its content or protection is no longer confirmed.
    private enum Ownership { None, Uncertain, Changed, Ours }

    // ServiceHost allows 30 seconds for its provider check, which runs after RUNNING, and 20 for a stop.
    private static readonly TimeSpan StartLimit = TimeSpan.FromSeconds(40);
    private static readonly TimeSpan ObservationTime = TimeSpan.FromSeconds(35);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan RemovalLimit = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(500);

    private readonly ITrialHost host;
    private readonly byte[] content, expectedSha256;
    private readonly string expectedPath;

    private TrialStage stage = TrialStage.Artifact;
    private bool changeAttempted, startAttempted, started, stopAttempted, unattributed, passed;
    private uint? exitCode, specificExitCode;
    private LogonRightFacts logonRight;
    private ITrialDirectory directory;
    private ITrialService service;
    private ITrialProcess process;
    private ITrialKeyChannel channel;
    private KeyTrialResult key = new KeyTrialResult(KeyOutcome.NotAttempted);
    private Ownership directoryOwner, serviceOwner;

    private ServiceTrial(ITrialHost host, byte[] content, byte[] expectedSha256, string expectedPath)
    {
        this.host = host;
        this.content = (byte[])content.Clone();
        this.expectedSha256 = (byte[])expectedSha256.Clone();
        this.expectedPath = expectedPath;
    }

    /// <param name="expectedSha256">Must come from the approval, not from the artifact's source.</param>
    /// <param name="expectedPath">The absolute path of the executable, without quotes. Must come from
    /// the approval as well, never from TrialPolicy or the host: both are compared with it.</param>
    public static TrialReport Run(ITrialHost host, byte[] content, byte[] expectedSha256, string expectedPath)
    {
        return new ServiceTrial(host, content, expectedSha256, expectedPath).Run();
    }

    private TrialReport Run()
    {
        try
        {
            Check();
            Place();
            Register();
            Start();
            UseKey();
            Stop();
            Remove();
            stage = TrialStage.Completed;
        }
        catch (Exception) { StopAfterFailure(); }
        // Both need the handles, so they come before the release.
        Residue processResidue = ObserveProcess();
        if (directoryOwner == Ownership.Ours) try { ConfirmPlacement(); } catch (Exception) { }
        // Released first: an open handle would keep a deleted service visible.
        Release(channel);
        Release(process);
        Release(service);
        Release(directory);
        Presence servicePresence = Find(host.FindService);
        // SCM drops a service only after it has stopped, so its absence settles a lost answer.
        if (serviceOwner == Ownership.Uncertain && servicePresence == Presence.Absent) processResidue = Residue.None;
        return new TrialReport(stage, changeAttempted, passed, exitCode, specificExitCode, new[] {
            Describe(TrialItem.Service, servicePresence, serviceOwner, processResidue),
            Describe(TrialItem.Directory, Find(host.FindDirectory), directoryOwner, processResidue),
            new ItemReport(TrialItem.Process, processResidue,
                processResidue == Residue.None ? ManualAction.None : ManualAction.Investigate),
            DescribeProfile(processResidue),
            DescribeLogonRight(),
        }, key);
    }

    private void Check()
    {
        TrialPolicy.RequireArtifact(content, expectedSha256);
        TrialPolicy.RequireExecutablePath(expectedPath);
        stage = TrialStage.Preflight;
        TrialPolicy.Require(host.FindService() == Presence.Absent && host.FindDirectory() == Presence.Absent
            && host.FindProfile() == Presence.Absent);
        LogonRightFacts facts = host.ReadLogonRight();
        TrialPolicy.RequireLogonRight(facts);
        logonRight = facts;
        TrialPolicy.RequireFileDescriptor(host.ReadParentDescriptor());
        channel = host.OpenKeyChannel();
        TrialPolicy.Require(channel != null);
    }

    private void Place()
    {
        stage = TrialStage.Place;
        changeAttempted = true;
        directoryOwner = Ownership.Uncertain; // Holds if the call throws.
        directoryOwner = Owner(host.CreateDirectory(out directory), directory);
        TrialPolicy.Require(directoryOwner == Ownership.Ours);
        directoryOwner = Ownership.Changed;
        TrialPolicy.Require(directory.ExecutablePath == expectedPath);
        directory.WriteNewExecutable((byte[])content.Clone());
        ConfirmPlacement();
    }

    private void ConfirmPlacement()
    {
        directoryOwner = Ownership.Changed; // Holds if the call throws.
        TrialPolicy.Require(directory.ExecutablePath == expectedPath);
        TrialPolicy.RequirePlacement(directory.Read(), content);
        directoryOwner = Ownership.Ours;
    }

    private void Register()
    {
        stage = TrialStage.Register;
        string imagePath = TrialPolicy.ImagePath(expectedPath);
        serviceOwner = Ownership.Uncertain;
        serviceOwner = Owner(host.CreateDisabledService(imagePath, out service), service);
        TrialPolicy.Require(serviceOwner == Ownership.Ours);

        stage = TrialStage.Restrict;
        service.SetUnrestrictedSid();
        service.SetRequiredPrivileges(TrialPolicy.RequiredPrivileges());
        TrialPolicy.Require(service.Inspect(ServiceTrialStage.Disabled).Matches);

        stage = TrialStage.Enable;
        service.SetDemandStart();
        ConfirmPlacement();
        // Still absent, so a profile seen after the start can be attributed to it.
        TrialPolicy.Require(host.FindProfile() == Presence.Absent);
        TrialPolicy.Require(service.Inspect(ServiceTrialStage.DemandStart).Matches);
    }

    private void Start()
    {
        stage = TrialStage.Start;
        startAttempted = true;
        service.Start();
        started = true;
        process = service.OpenProcess();
        TrialPolicy.Require(process != null);
        TimeSpan began = host.Elapsed;
        while (ReadOwnStatus() != TrialServiceState.Running)
        {
            TrialPolicy.Require(host.Elapsed - began < StartLimit);
            host.Pause(PollInterval);
        }

        // RUNNING precedes the provider check, so it has to last longer than that check may take.
        stage = TrialStage.Observe;
        began = host.Elapsed;
        while (host.Elapsed - began < ObservationTime)
        {
            host.Pause(PollInterval);
            TrialPolicy.Require(ReadOwnStatus() == TrialServiceState.Running);
        }
    }

    // Until here no key was used, and a service that is not healthy never gets one.
    private void UseKey()
    {
        stage = TrialStage.Connect;
        channel.Accept(process);
        stage = TrialStage.Key;
        key = new KeyTrialResult(KeyOutcome.Unknown); // Holds if the call breaks its promise and throws.
        try { key = channel.Run() ?? key; }
        catch (Exception) { }
    }

    // Also after a failed key, so that the service is judged on its own.
    private void Stop()
    {
        stage = TrialStage.Stop;
        TrialPolicy.Require(ReadOwnStatus() == TrialServiceState.Running);
        stopAttempted = true;
        service.RequestStop();
        TrialPolicy.Require(AwaitStop(false) && exitCode == 0 && specificExitCode == 0);
        passed = true;
        if (key.Outcome == KeyOutcome.Passed) return;
        stage = TrialStage.Key; // The first failure, which also keeps everything in place.
        TrialPolicy.Require(false);
    }

    private void Remove()
    {
        stage = TrialStage.Recheck;
        ConfirmPlacement();
        TrialPolicy.Require(process.HasExited);
        // Last, because someone else may have started it again since the stop.
        TrialPolicy.Require(service.Inspect(ServiceTrialStage.Removal).Matches);

        stage = TrialStage.RemoveService;
        service.Delete();
        // Without the handle, whatever has the name may be a pending removal or a newcomer.
        serviceOwner = Ownership.Uncertain;
        service.Dispose();
        service = null;
        TimeSpan began = host.Elapsed;
        while (host.FindService() != Presence.Absent)
        {
            TrialPolicy.Require(host.Elapsed - began < RemovalLimit);
            host.Pause(PollInterval);
        }
        serviceOwner = Ownership.None;

        // Only now can nothing refer to the file any more.
        stage = TrialStage.RemoveFiles;
        ConfirmPlacement();
        directory.Delete();
        directoryOwner = Ownership.Uncertain;
        directory.Dispose();
        directory = null;
        TrialPolicy.Require(host.FindDirectory() == Presence.Absent);
        directoryOwner = Ownership.None;
    }

    // Any process other than the one from our single start means that someone else may be acting too.
    private TrialServiceState ReadStatus()
    {
        ServiceStatusFacts status = service.ReadStatus();
        if (status.State != TrialServiceState.Stopped)
            unattributed |= process == null || status.ProcessId != process.Id;
        else if (started && !unattributed)
        {
            exitCode = status.ExitCode;
            specificExitCode = status.SpecificExitCode;
        }
        return status.State;
    }

    private TrialServiceState ReadOwnStatus()
    {
        TrialServiceState state = ReadStatus();
        TrialPolicy.Require(!unattributed && (state == TrialServiceState.StartPending || state == TrialServiceState.Running));
        return state;
    }

    // True only if the service reports STOPPED and the process of our start has ended.
    // Asks for a normal stop at most once in the whole trial. Never ends the process.
    private bool AwaitStop(bool afterFailure)
    {
        TimeSpan began = host.Elapsed;
        while (true)
        {
            try
            {
                TrialServiceState state = ReadStatus();
                // Leaves a process alone that is not known to be from our start.
                if (unattributed) return false;
                if (state == TrialServiceState.Stopped && (process == null || process.HasExited)) return process != null;
                if (state == TrialServiceState.Running && !stopAttempted)
                {
                    stopAttempted = true;
                    service.RequestStop();
                }
            }
            catch (Exception) { if (!afterFailure) throw; }
            if (host.Elapsed - began >= StopLimit) return false;
            host.Pause(PollInterval);
        }
    }

    private void StopAfterFailure()
    {
        if (!startAttempted || passed) return;
        try { AwaitStop(true); }
        catch (Exception) { }
    }

    // Whoever started it: only the service can tell about a process that is not from our start.
    private Residue ObserveProcess()
    {
        if (serviceOwner == Ownership.Uncertain) return Residue.Unknown;
        // Never made, or gone after our process had ended.
        if (service == null) return Residue.None;
        try
        {
            if (process != null && !process.HasExited) return Residue.Present;
            TrialServiceState state = service.ReadStatus().State;
            if (state != TrialServiceState.Stopped) return state == TrialServiceState.Unknown ? Residue.Unknown : Residue.Present;
            // STOPPED does not show that the process of our start has ended.
            return startAttempted && process == null ? Residue.Unknown : Residue.None;
        }
        catch (Exception) { return Residue.Unknown; }
    }

    private static Ownership Owner(Creation creation, IDisposable created)
    {
        if (creation == Creation.Created && created != null) return Ownership.Ours;
        return (creation == Creation.Exists || creation == Creation.Refused) && created == null
            ? Ownership.None : Ownership.Uncertain;
    }

    private static Presence Find(Func<Presence> find)
    {
        try { return find(); }
        catch (Exception) { return Presence.Unknown; }
    }

    // Nothing may be cleaned up while a process of the service could still be using it.
    private static ItemReport Describe(TrialItem item, Presence presence, Ownership owner, Residue processResidue)
    {
        if (presence == Presence.Present)
            return new ItemReport(item, Residue.Present, owner == Ownership.Ours && processResidue == Residue.None
                ? ManualAction.Cleanup : ManualAction.Investigate);
        // What we made is given up only after its removal: if it vanished, someone else touched it.
        if (presence == Presence.Absent && owner != Ownership.Ours && owner != Ownership.Changed)
            return new ItemReport(item, Residue.None, ManualAction.None);
        return new ItemReport(item, Residue.Unknown, ManualAction.Investigate);
    }

    // The profile is made by Windows, not through a handle of ours. A normal run leaves one.
    private ItemReport DescribeProfile(Residue processResidue)
    {
        Presence presence = Find(host.FindProfile);
        // It was absent right before the start, and the process shows that the start took place.
        return Describe(TrialItem.Profile, presence,
            presence == Presence.Present && process != null ? Ownership.Ours : Ownership.None, processResidue);
    }

    private ItemReport DescribeLogonRight()
    {
        try
        {
            // Nothing was changed, and there may be no baseline to compare with.
            if (!changeAttempted) return new ItemReport(TrialItem.LogonRight, Residue.None, ManualAction.None);
            if (TrialPolicy.SameLogonRight(logonRight, host.ReadLogonRight()))
                return new ItemReport(TrialItem.LogonRight, Residue.None, ManualAction.None);
            return new ItemReport(TrialItem.LogonRight, Residue.Present, ManualAction.Investigate);
        }
        catch (Exception) { return new ItemReport(TrialItem.LogonRight, Residue.Unknown, ManualAction.Investigate); }
    }

    private static void Release(IDisposable owned)
    {
        try { if (owned != null) owned.Dispose(); }
        catch (Exception) { }
    }
}
