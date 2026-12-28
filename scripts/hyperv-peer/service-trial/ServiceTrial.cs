using System;
using System.Collections.Generic;

// One supervised trial of the keyless service: create, restrict, start once, stop, remove.
// Trial only; it does not replace the staged approvals of HOST-SETUP.md.
// The first failure ends the flow. Only a run without any failure deletes something, and only
// through the handles of what it created.
internal sealed class ServiceTrial
{
    private enum Ownership { None, Uncertain, Ours }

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
    private bool changeAttempted, startAttempted, started, stopAttempted, passed;
    private uint? exitCode, specificExitCode;
    private LogonRightFacts logonRight;
    private ITrialDirectory directory;
    private ITrialService service;
    private ITrialProcess process;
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
            StartAndStop();
            Remove();
            stage = TrialStage.Completed;
        }
        catch (Exception) { StopAfterFailure(); }
        Residue processResidue = ObserveProcess();
        // Released first: an open handle would keep a deleted service visible.
        Release(process);
        Release(service);
        Release(directory);
        return new TrialReport(stage, changeAttempted, passed, exitCode, specificExitCode, new[] {
            Describe(TrialItem.Service, Find(host.FindService), serviceOwner),
            Describe(TrialItem.Directory, Find(host.FindDirectory), directoryOwner),
            new ItemReport(TrialItem.Process, processResidue,
                processResidue == Residue.None ? ManualAction.None : ManualAction.Investigate),
            DescribeProfile(),
            DescribeLogonRight(),
        });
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
    }

    private void Place()
    {
        stage = TrialStage.Place;
        changeAttempted = true;
        directoryOwner = Ownership.Uncertain; // Holds if the call throws.
        directoryOwner = Owner(host.CreateDirectory(out directory), directory);
        TrialPolicy.Require(directoryOwner == Ownership.Ours);
        TrialPolicy.Require(directory.ExecutablePath == expectedPath);
        directory.WriteNewExecutable((byte[])content.Clone());
        RequirePlacement();
    }

    private void RequirePlacement()
    {
        TrialPolicy.Require(directory.ExecutablePath == expectedPath);
        TrialPolicy.RequirePlacement(directory.Read(), content);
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
        RequirePlacement();
        // Still absent, so a profile seen after the start can be attributed to it.
        TrialPolicy.Require(host.FindProfile() == Presence.Absent);
        TrialPolicy.Require(service.Inspect(ServiceTrialStage.DemandStart).Matches);
    }

    private void StartAndStop()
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

        stage = TrialStage.Stop;
        stopAttempted = true;
        service.RequestStop();
        TrialPolicy.Require(AwaitStop(false) && exitCode == 0 && specificExitCode == 0);
        passed = true;
    }

    private void Remove()
    {
        stage = TrialStage.Recheck;
        RequirePlacement();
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
        RequirePlacement();
        directory.Delete();
        directoryOwner = Ownership.Uncertain;
        directory.Dispose();
        directory = null;
        TrialPolicy.Require(host.FindDirectory() == Presence.Absent);
        directoryOwner = Ownership.None;
    }

    // Any process other than the one from our single start means that someone else is acting too.
    private TrialServiceState ReadOwnStatus()
    {
        ServiceStatusFacts status = service.ReadStatus();
        Record(status);
        TrialPolicy.Require((status.State == TrialServiceState.StartPending || status.State == TrialServiceState.Running)
            && status.ProcessId == process.Id);
        return status.State;
    }

    private void Record(ServiceStatusFacts status)
    {
        if (status.State != TrialServiceState.Stopped) return;
        exitCode = status.ExitCode;
        specificExitCode = status.SpecificExitCode;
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
                ServiceStatusFacts status = service.ReadStatus();
                Record(status);
                if (status.State == TrialServiceState.Stopped && (process == null || process.HasExited)) return process != null;
                // Leaves a process alone that is not known to be from our start.
                if (status.State != TrialServiceState.Stopped && process != null && status.ProcessId != process.Id) return false;
                if (status.State == TrialServiceState.Running && started && !stopAttempted)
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

    private Residue ObserveProcess()
    {
        if (!startAttempted) return Residue.None;
        if (process == null) return Residue.Unknown;
        try { return process.HasExited ? Residue.None : Residue.Present; }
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

    private static ItemReport Describe(TrialItem item, Presence presence, Ownership owner)
    {
        if (presence == Presence.Present)
            return new ItemReport(item, Residue.Present, owner == Ownership.Ours ? ManualAction.Cleanup : ManualAction.Investigate);
        // Ours is given up only after a confirmed removal: a vanished item was touched by someone else.
        if (presence == Presence.Absent && owner != Ownership.Ours) return new ItemReport(item, Residue.None, ManualAction.None);
        return new ItemReport(item, Residue.Unknown, ManualAction.Investigate);
    }

    // The profile is made by Windows, not through a handle of ours. A normal run leaves one.
    private ItemReport DescribeProfile()
    {
        Presence presence = Find(host.FindProfile);
        // It was absent right before the start, and the process shows that the start took place.
        return Describe(TrialItem.Profile, presence,
            presence == Presence.Present && process != null ? Ownership.Ours : Ownership.None);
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
