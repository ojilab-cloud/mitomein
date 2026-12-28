using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

// Connects the inspection component to the flow. Every value it hands over was read from SCM.
internal sealed class InspectedConfiguration : ITrialConfigurationReader
{
    private const int Connect = 1; // SC_MANAGER_CONNECT.
    private const int MaximumName = 256; // Characters of a service name, without the final zero.

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool GetServiceKeyNameW(ScmHandle manager, string displayName, StringBuilder name, ref int size);

    // The inspection does not hand out what it judged, so the facts come from a second read.
    // The policy of the flow judges that one.
    public ServiceFacts ReadBeforeStart(SafeHandle service, string executablePath, bool enabled)
    {
        ServiceTrialStage stage = enabled ? ServiceTrialStage.DemandStart : ServiceTrialStage.Disabled;
        TrialPolicy.Require(ServiceTrialPolicy.Inspect(service, executablePath, stage).Matches);
        return Read(service);
    }

    public ServiceFacts ReadForRemoval(SafeHandle service) { return Read(service); }

    private static ServiceFacts Read(SafeHandle service)
    {
        ServiceTrialSnapshot s = ServiceTrialSnapshot.Read(service);
        // ServiceFacts has no place for these, and the inspection cannot judge them after a run.
        TrialPolicy.Require(s.Tag == 0 && s.ResetPeriod == 0 && string.IsNullOrEmpty(s.RebootMessage) && s.Protection == 0);
        byte[] descriptor = new byte[s.Security.BinaryLength];
        s.Security.GetBinaryForm(descriptor, 0);
        return new ServiceFacts {
            Name = ReadName(s.DisplayName), DisplayName = s.DisplayName, Account = s.Account, ImagePath = s.Program,
            LoadOrderGroup = s.LoadOrderGroup, RecoveryCommand = s.RecoveryCommand, Type = s.Type, StartType = s.Start,
            ErrorControl = s.ErrorControl, SidType = s.SidType, RecoveryActions = s.RecoveryActions, Triggers = s.Triggers,
            DelayedStart = s.DelayedStart != 0, RecoveryOnError = s.NonCrashRecovery != 0,
            // A list that is not set is empty here, which the policy refuses for privileges.
            Dependencies = Copy(s.Dependencies), RequiredPrivileges = Copy(s.Privileges), Descriptor = descriptor,
        };
    }

    // No query returns the name behind a handle. This asks which service has the display name
    // that was read through the handle; SCM keeps display names unique.
    private static string ReadName(string displayName)
    {
        TrialPolicy.Require(!string.IsNullOrEmpty(displayName));
        using (ScmHandle manager = ScmHandle.OpenManager(Connect))
        {
            StringBuilder name = new StringBuilder(MaximumName + 1);
            int size = name.Capacity;
            TrialPolicy.Require(!manager.IsInvalid && GetServiceKeyNameW(manager, displayName, name, ref size));
            return name.ToString();
        }
    }

    private static string[] Copy(ICollection<string> values)
    {
        string[] copy = new string[values == null ? 0 : values.Count];
        if (values != null) values.CopyTo(copy, 0);
        return copy;
    }
}
