using System;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

// Accepts exact, known-good facts only. Anything missing or unfamiliar is a refusal, never a
// reason to change a right or an ACL.
internal static class TrialPolicy
{
    // The one place of the trial. A host whose Program Files is elsewhere is refused.
    public const string ParentPath = @"C:\Program Files";
    public const string DirectoryName = "MitomeinHyperVTrial418dc0f1";
    public const string FileName = "ServiceHost.exe";
    // Next to the directory of the trial, and left for the caller of the launcher.
    public const string ReceiptName = "MitomeinHyperVTrialReceipt418dc0f1.txt";
    private const string ExecutablePath = ParentPath + "\\" + DirectoryName + "\\" + FileName;
    private const string AllServices = "S-1-5-80-0";

    // What the inspection of the service expects to read back.
    public static string[] RequiredPrivileges() { return new[] { ServiceTrialExpectation.OnlyPrivilege }; }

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

    // Exactly one spelling, so that the approval names the very path that will be used.
    public static void RequireExecutablePath(string path)
    {
        Require(string.Equals(path, ExecutablePath, StringComparison.Ordinal));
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

    // Quoted because an unquoted path with spaces lets SCM try other files first.
    public static string ImagePath(string executablePath)
    {
        RequireExecutablePath(executablePath);
        return "\"" + executablePath + "\"";
    }

    // Everyone but the administrators gets at most FileRead. This judges a short list of plain
    // entries; it does not evaluate arbitrary Windows ACLs.
    public static void RequireFileDescriptor(byte[] bytes)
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
            Require(IsAdministrator(ace.SecurityIdentifier) || inheritedByOwner || (ace.AccessMask & ~FileRead) == 0);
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
