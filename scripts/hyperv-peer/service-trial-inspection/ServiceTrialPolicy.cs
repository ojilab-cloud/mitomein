using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

// Disabled: registered and restricted. DemandStart: the same service, just before its only start.
internal enum ServiceTrialStage { Disabled, DemandStart }

internal struct ServiceTrialVerdict
{
    public readonly ServiceTrialItem Refused; // None only when every condition was read and met.
    public readonly bool Unreadable;
    public ServiceTrialVerdict(ServiceTrialItem refused, bool unreadable) { Refused = refused; Unreadable = unreadable; }
    public bool Matches { get { return Refused == ServiceTrialItem.None; } }
}

// Compares the reported configuration with one fixed policy. A match is not permission to
// start: it says nothing about the program file, its directory, the approval or the token
// that the process will get, and a handle does not tell which service name it was opened with.
internal static class ServiceTrialPolicy
{
    private const int Disabled = 4, ErrorNormal = 1, Stopped = 1, NeverStarted = 1077;
    private const string OnlyPrivilege = "SeChangeNotifyPrivilege";
    private const string LocalSystem = "S-1-5-18", Administrators = "S-1-5-32-544", Interactive = "S-1-5-4", Service = "S-1-5-6";

    private const int AllAccess = 0xF01FF; // SERVICE_ALL_ACCESS.
    // Query config and status, enumerate dependents, interrogate, user-defined control, READ_CONTROL:
    // what the default descriptor grants to others. Not start, stop, pause or any change.
    private const int OthersAccess = 0x2018D;

    // One spelling only: a drive, plain names and .exe, without dot segments or trailing dots and spaces.
    private static readonly Regex PlainPath = new Regex(
        @"\A[A-Z]:(?:\\[A-Za-z0-9_](?:[A-Za-z0-9 ._()-]*[A-Za-z0-9_)-])?)+\.exe\z", RegexOptions.CultureInvariant);

    /// <param name="service">Borrowed handle of the service that the same process created.</param>
    /// <param name="program">Approved absolute path, without quotes. Never taken from the service.</param>
    public static ServiceTrialVerdict Inspect(SafeHandle service, string program, ServiceTrialStage stage)
    {
        if (program == null || program.Length >= 260 || !PlainPath.IsMatch(program)
            || (stage != ServiceTrialStage.Disabled && stage != ServiceTrialStage.DemandStart))
            return new ServiceTrialVerdict(ServiceTrialItem.Expectation, false);
        try { return new ServiceTrialVerdict(Compare(ServiceTrialSnapshot.Read(service), program, stage), false); }
        catch (ServiceTrialUnreadableException error) { return new ServiceTrialVerdict(error.Item, true); }
    }

    private static ServiceTrialItem Compare(ServiceTrialSnapshot s, string program, ServiceTrialStage stage)
    {
        if (s.Type != HyperVHostSetupPolicy.ServiceOwnProcess) return ServiceTrialItem.Type;
        if (s.Start != (stage == ServiceTrialStage.Disabled ? Disabled : HyperVHostSetupPolicy.ServiceDemandStart)
            || s.DelayedStart != 0) return ServiceTrialItem.Start;
        if (s.ErrorControl != ErrorNormal) return ServiceTrialItem.ErrorControl;
        if (!Same(s.Program, "\"" + program + "\"")) return ServiceTrialItem.Program;
        if (!Same(s.Account, HyperVHostSetupPolicy.ServiceAccount)) return ServiceTrialItem.Account;
        if (!Same(s.DisplayName, HyperVHostSetupPolicy.ServiceName)) return ServiceTrialItem.Name;
        if (!string.IsNullOrEmpty(s.LoadOrderGroup) || s.Tag != 0
            || (s.Dependencies != null && s.Dependencies.Count != 0)) return ServiceTrialItem.Dependencies;
        if (s.ResetPeriod != 0 || s.RecoveryActions != 0 || s.NonCrashRecovery != 0
            || !string.IsNullOrEmpty(s.RebootMessage) || !string.IsNullOrEmpty(s.RecoveryCommand)) return ServiceTrialItem.Recovery;
        if (s.Triggers != 0) return ServiceTrialItem.Trigger;
        if (s.SidType != HyperVHostSetupPolicy.ServiceSidTypeUnrestricted) return ServiceTrialItem.ServiceSid;
        // A missing or empty list would leave the default privileges of the account.
        if (s.Privileges == null || s.Privileges.Count != 1 || !Same(s.Privileges[0], OnlyPrivilege)) return ServiceTrialItem.Privileges;
        if (s.Protection != 0) return ServiceTrialItem.Protection;
        if (!IsRestricted(s.Security)) return ServiceTrialItem.Access;
        if (s.StatusType != HyperVHostSetupPolicy.ServiceOwnProcess || s.State != Stopped || s.AcceptedControls != 0
            || s.ExitCode != NeverStarted || s.SpecificExitCode != 0 || s.ProcessId != 0 || s.StatusFlags != 0) return ServiceTrialItem.Status;
        return ServiceTrialItem.None;
    }

    // Only entries whose meaning is fixed here. This is not a general access evaluation.
    private static bool IsRestricted(RawSecurityDescriptor security)
    {
        if (security.Owner == null || !IsAdministrative(security.Owner)
            || (security.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0
            || security.DiscretionaryAcl == null || security.DiscretionaryAcl.Count == 0) return false;
        foreach (GenericAce entry in security.DiscretionaryAcl)
        {
            CommonAce ace = entry as CommonAce;
            if (ace == null || ace.IsCallback || ace.AceFlags != AceFlags.None || ace.AceQualifier != AceQualifier.AccessAllowed) return false;
            string sid = ace.SecurityIdentifier.Value;
            int allowed = IsAdministrative(ace.SecurityIdentifier) ? AllAccess : sid == Interactive || sid == Service ? OthersAccess : 0;
            if (allowed == 0 || (ace.AccessMask & ~allowed) != 0) return false;
        }
        return true;
    }

    private static bool IsAdministrative(SecurityIdentifier sid) { return sid.Value == LocalSystem || sid.Value == Administrators; }
    private static bool Same(string actual, string expected) { return string.Equals(actual, expected, StringComparison.Ordinal); }
}
