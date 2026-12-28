// What the trial flow and the inspection share. Without native calls, so that code that only
// needs the contract does not get the queries.

// Disabled: registered and restricted. DemandStart: the same service, just before its only start.
// Both require that it has never been started.
// Removal: after its only start and a clean stop, just before its deletion.
internal enum ServiceTrialStage { Disabled, DemandStart, Removal }

// The part of the service that could not be read, or that differs from the fixed policy.
internal enum ServiceTrialItem
{
    None, Environment, Expectation, Handle, Status, Type, Start, ErrorControl, Program, Account, Name, Dependencies,
    Recovery, Trigger, ServiceSid, Privileges, Protection, Access,
}

// A class, so that a verdict that nobody made is null and not a match.
internal sealed class ServiceTrialVerdict
{
    public readonly ServiceTrialItem Refused; // None only when every condition was read and met.
    public readonly bool Unreadable;
    public ServiceTrialVerdict(ServiceTrialItem refused, bool unreadable) { Refused = refused; Unreadable = unreadable; }
    public bool Matches { get { return Refused == ServiceTrialItem.None; } }
}

internal static class ServiceTrialExpectation
{
    // The service checks its own token and refuses others; the final list is the Human's decision.
    public const string OnlyPrivilege = "SeChangeNotifyPrivilege";
}
