using System;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

// Accepts exact, known-good facts only. Anything missing or unfamiliar is a refusal, never a
// reason to change a right or an ACL.
internal static class TrialPolicy
{
    public const string FileName = "ServiceHost.exe";
    private const string AllServices = "S-1-5-80-0";
    private const int Disabled = 4, ErrorNormal = 1;

    // The service checks its own token and refuses others; the final list is the Human's decision.
    public static string[] RequiredPrivileges() { return new[] { "SeChangeNotifyPrivilege" }; }

    // Query configuration and status, enumerate dependents, interrogate, user-defined control,
    // read control. Without start, stop, pause, change, delete or ownership.
    private const int ServiceRead = 0x2018D;
    // FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, and the generic forms used by inherited entries.
    private const int FileRead = 0x1200A9 | unchecked((int)0xA0000000);

    private static readonly string[] Administrators = {
        "S-1-5-18", "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
    };

    public static void RequireArtifact(byte[] content, byte[] expectedSha256)
    {
        Require(content != null && content.Length > 0 && expectedSha256 != null && expectedSha256.Length == 32);
        using (SHA256 sha = SHA256.Create()) Require(Same(sha.ComputeHash(content), expectedSha256));
    }

    // Any deny entry is refused: whether it covers the account needs its full group list.
    public static void RequireLogonRight(LogonRightFacts facts)
    {
        Require(Array.IndexOf(facts.Granted, AllServices) >= 0 && facts.Denied.Length == 0);
    }

    public static bool SameLogonRight(LogonRightFacts left, LogonRightFacts right)
    {
        return new HashSet<string>(left.Granted).SetEquals(right.Granted)
            && new HashSet<string>(left.Denied).SetEquals(right.Denied);
    }

    public static void RequirePlacement(PlacementFacts facts, byte[] content)
    {
        Require(!facts.HasLink && facts.Names.Length == 1 && facts.Names[0] == FileName && Same(facts.Content, content));
        RequireFileDescriptor(facts.DirectoryDescriptor);
        RequireFileDescriptor(facts.FileDescriptor);
    }

    public static void RequireService(ServiceFacts facts, string executablePath, bool enabled)
    {
        Require(facts.Name == HyperVHostSetupPolicy.ServiceName && facts.DisplayName == HyperVHostSetupPolicy.ServiceName
            && string.Equals(facts.Account, HyperVHostSetupPolicy.ServiceAccount, StringComparison.OrdinalIgnoreCase)
            && facts.ImagePath == ImagePath(executablePath)
            && facts.Type == HyperVHostSetupPolicy.ServiceOwnProcess
            && facts.StartType == (enabled ? HyperVHostSetupPolicy.ServiceDemandStart : Disabled)
            && facts.ErrorControl == ErrorNormal
            && facts.SidType == HyperVHostSetupPolicy.ServiceSidTypeUnrestricted
            && string.IsNullOrEmpty(facts.LoadOrderGroup) && facts.Dependencies.Length == 0
            && facts.Triggers == 0 && !facts.DelayedStart
            && facts.RecoveryActions == 0 && !facts.RecoveryOnError && string.IsNullOrEmpty(facts.RecoveryCommand));
        string[] privileges = RequiredPrivileges();
        Require(facts.RequiredPrivileges.Length == privileges.Length);
        for (int i = 0; i < privileges.Length; i++) Require(facts.RequiredPrivileges[i] == privileges[i]);
        RequireDescriptor(facts.Descriptor, ServiceRead);
    }

    // Quoted because an unquoted path with spaces lets SCM try other files first.
    public static string ImagePath(string executablePath)
    {
        Require(!string.IsNullOrEmpty(executablePath) && executablePath.IndexOf('"') < 0
            && executablePath.EndsWith("\\" + FileName, StringComparison.Ordinal));
        return "\"" + executablePath + "\"";
    }

    public static void RequireFileDescriptor(byte[] descriptor) { RequireDescriptor(descriptor, FileRead); }

    // Everyone but the administrators gets at most readMask. This judges a short list of plain
    // entries; it does not evaluate arbitrary Windows ACLs.
    private static void RequireDescriptor(byte[] bytes, int readMask)
    {
        Require(bytes != null && bytes.Length > 0 && bytes.Length <= 65536);
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(bytes, 0);
        Require(descriptor.Owner != null && IsAdministrator(descriptor.Owner));
        // A missing DACL grants everything to everyone.
        Require((descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) != 0 && descriptor.DiscretionaryAcl != null);
        foreach (GenericAce entry in descriptor.DiscretionaryAcl)
        {
            CommonAce ace = entry as CommonAce;
            Require(ace != null && !ace.IsCallback && ace.AceQualifier == AceQualifier.AccessAllowed);
            // CREATOR OWNER only shapes entries of future children, whose owner is an administrator.
            bool inheritedByOwner = ace.SecurityIdentifier.Value == "S-1-3-0" && (ace.AceFlags & AceFlags.InheritOnly) != 0;
            Require(IsAdministrator(ace.SecurityIdentifier) || inheritedByOwner || (ace.AccessMask & ~readMask) == 0);
        }
    }

    private static bool IsAdministrator(SecurityIdentifier sid) { return Array.IndexOf(Administrators, sid.Value) >= 0; }

    private static bool Same(byte[] left, byte[] right)
    {
        if (left == null || right == null || left.Length != right.Length) return false;
        for (int i = 0; i < left.Length; i++) if (left[i] != right[i]) return false;
        return true;
    }

    public static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("The trial condition is not met.");
    }
}
