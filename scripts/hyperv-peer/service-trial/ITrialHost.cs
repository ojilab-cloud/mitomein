using System;

// Everything the trial may ask of a host. There is deliberately no member that opens or deletes
// something by name, ends a process, deletes a profile, grants a right, changes an ACL or
// restarts the host. Every member may throw; the flow then treats its effect as unknown.
internal enum Presence { Unknown, Absent, Present }

// Exists and Refused promise that this call created nothing.
internal enum Creation { Unknown, Created, Exists, Refused }

internal enum TrialServiceState { Unknown, Stopped, StartPending, StopPending, Running }

internal interface ITrialHost
{
    // A monotonic clock, unrelated to the time of day.
    TimeSpan Elapsed { get; }
    void Pause(TimeSpan duration);

    // The fixed names of TrialPolicy only. A service that is marked for deletion is Present.
    Presence FindService();
    Presence FindDirectory();
    // Both the profile directory and the profile list entry of the dedicated account.
    Presence FindProfile();
    LogonRightFacts ReadLogonRight();
    // The directory that will contain the trial directory. Throws unless it is TrialPolicy.ParentPath.
    byte[] ReadParentDescriptor();
    // Throws unless the trial key belongs to the fixed service and the channel is newly made.
    // Uses no key. The channel ends with this process, so it is no change of the host.
    ITrialKeyChannel OpenKeyChannel();

    // Both must fail atomically if the name is taken, and never open what is there.
    Creation CreateDirectory(out ITrialDirectory directory);
    // Creates the service disabled, in one call, with the fixed definition.
    Creation CreateDisabledService(string imagePath, out ITrialService service);
}

// Holds the directory and file it created open without delete sharing, so that neither can be
// replaced under the same name while this object lives.
internal interface ITrialDirectory : IDisposable
{
    // Where the file really is or will be, for comparison with the approved path.
    string ExecutablePath { get; }
    void WriteNewExecutable(byte[] content);
    PlacementFacts Read();
    // Deletes the one file it wrote and then the directory only if that is empty.
    void Delete();
}

// Holds the handle returned by the creation. Nothing here looks the service up by name.
internal interface ITrialService : IDisposable
{
    void SetUnrestrictedSid();
    void SetRequiredPrivileges(string[] privileges);
    void SetDemandStart();
    // Compares the whole service, including its status, with the one policy for this stage.
    ServiceTrialVerdict Inspect(ServiceTrialStage stage);
    ServiceStatusFacts ReadStatus();
    void Start();
    // Returns null unless the opened process is the one that the service currently reports.
    ITrialProcess OpenProcess();
    void RequestStop();
    void Delete();
}

// The way to the running service, and with it the one trial key.
internal interface ITrialKeyChannel : IDisposable
{
    // Once only. Throws unless the service of this very process has connected. Uses no key.
    void Accept(ITrialProcess process);
    // Once only, after Accept. Creates the key, lets the service sign, and deletes the key.
    // Reports a failure instead of throwing.
    KeyTrialResult Run();
}

// Query and synchronize access only.
internal interface ITrialProcess : IDisposable
{
    int Id { get; }
    bool HasExited { get; }
}

internal sealed class LogonRightFacts
{
    public string[] Granted { get; set; } // SIDs holding the allow and deny right to log on as a service.
    public string[] Denied { get; set; }
}

internal sealed class PlacementFacts
{
    public string[] Names { get; set; } // Every entry of the directory.
    public bool HasLink { get; set; }
    public byte[] Content { get; set; }
    public byte[] DirectoryDescriptor { get; set; }
    public byte[] FileDescriptor { get; set; }
}

internal sealed class ServiceStatusFacts
{
    public TrialServiceState State { get; set; }
    public int ProcessId { get; set; }
    public uint ExitCode { get; set; }
    public uint SpecificExitCode { get; set; }
}
