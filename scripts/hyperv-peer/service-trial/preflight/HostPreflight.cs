using System;
using System.Collections.Generic;
using System.Security.Principal;

// Answers FindService, FindProfile and ReadLogonRight of ITrialHost for the fixed service.
// Everything is a query. Absent and an empty right are reported only for the one result that
// Windows uses for them; any other result is Unknown or an exception, which the trial refuses.
internal static class HostPreflight
{
    internal enum ServiceRecord { Unknown, Absent, Present, DeletePending }

    // SHA-1 of the upper-case service name. Windows has to derive the same value: looking for the
    // wrong SID would find no profile and be mistaken for a clean host. The account name itself
    // cannot be relied on to resolve before the service exists.
    public const string ServiceSid = "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820";

    private const string Services = @"SYSTEM\CurrentControlSet\Services";
    private const string ProfileList = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    // A service that waits for its deletion still holds the name.
    public static Presence FindService()
    {
        switch (ReadServiceRecord())
        {
            case ServiceRecord.Absent: return Presence.Absent;
            case ServiceRecord.Present:
            case ServiceRecord.DeletePending: return Presence.Present;
            default: return Presence.Unknown;
        }
    }

    public static ServiceRecord ReadServiceRecord()
    {
        const string name = HyperVHostSetupPolicy.ServiceName;
        int status = HostQueries.OpenService(name);
        if (status == HostQueries.ServiceMarkedForDelete) return ServiceRecord.DeletePending;
        if (status != HostQueries.Success && status != HostQueries.ServiceDoesNotExist) return ServiceRecord.Unknown;
        using (RegistryKeyHandle services = HostQueries.OpenLocalMachine(Services))
        {
            if (status == HostQueries.Success)
                return HostQueries.IsFlagSet(services, name, "DeleteFlag") ? ServiceRecord.DeletePending : ServiceRecord.Present;
            // A key without a service in SCM could come back as a service at the next boot.
            switch (HostQueries.FindKey(services, name))
            {
                case Presence.Absent: return ServiceRecord.Absent;
                case Presence.Present: return ServiceRecord.Present;
                default: return ServiceRecord.Unknown;
            }
        }
    }

    public static Presence FindProfile()
    {
        if (HostQueries.DeriveServiceSid(HyperVHostSetupPolicy.ServiceName) != ServiceSid) return Presence.Unknown;
        List<Presence> traces = new List<Presence>();
        using (RegistryKeyHandle profiles = HostQueries.OpenLocalMachine(ProfileList))
        {
            traces.Add(HostQueries.FindKey(profiles, ServiceSid));
            // Windows sets an entry aside under this name when it could not load the profile.
            traces.Add(HostQueries.FindKey(profiles, ServiceSid + ".bak"));
        }
        traces.Add(HostQueries.FindUserHive(ServiceSid));
        traces.Add(HostQueries.FindUserHive(ServiceSid + "_Classes"));
        // Windows appends a suffix if the plain name is taken, so any such name counts.
        traces.Add(HostQueries.FindEntry(HostQueries.ReadProfilesDirectory(), HyperVHostSetupPolicy.ServiceName));
        if (traces.Contains(Presence.Present)) return Presence.Present;
        return traces.Contains(Presence.Unknown) ? Presence.Unknown : Presence.Absent;
    }

    // Returns who holds the rights. Whether that is acceptable is decided by TrialPolicy.
    public static LogonRightFacts ReadLogonRight()
    {
        using (PolicyHandle policy = HostQueries.OpenLocalPolicy())
        {
            return new LogonRightFacts {
                Granted = Values(HostQueries.ReadHolders(policy, "SeServiceLogonRight")),
                Denied = Values(HostQueries.ReadHolders(policy, "SeDenyServiceLogonRight")),
            };
        }
    }

    private static string[] Values(SecurityIdentifier[] sids)
    {
        return Array.ConvertAll(sids, delegate(SecurityIdentifier sid) { return sid.Value; });
    }
}
