using System;
using System.Security.AccessControl;
using System.Security.Principal;

// The service of the one trial. Both trial programs are compiled with this file instead of
// HyperVHostSetupPolicy.cs, which names the real service. The class has the same name on purpose:
// a build with both files, or with neither, fails. Everything but the service name is a literal copy,
// so the rule for a key descriptor is no weaker here; identity/tests/check.sh compares the texts.
// The name is fixed for one run. A run leaves the profile of this account, and the next one refuses
// it. Both programs also refuse before any use of a key if Windows gives the name another SID than
// the one that the trial key is made for.
public static class HyperVHostSetupPolicy
{
    public const string ServiceName = "MitomeinHyperVTrial418dc0f1";
    public const string ServiceAccount = @"NT SERVICE\" + ServiceName;
    public const int ServiceOwnProcess = 0x10;
    public const int ServiceDemandStart = 3;
    public const int ServiceSidTypeUnrestricted = 1;
    private const int GenericRead = unchecked((int)0x80000000);
    private const int StoredRead = 0x00120089;
    private static readonly SecurityIdentifier SystemSid = new SecurityIdentifier("S-1-5-18");

    private static SecurityIdentifier RequireServiceSid(string expectedServiceSid)
    {
        SecurityIdentifier sid = new SecurityIdentifier(expectedServiceSid);
        if (!System.Text.RegularExpressions.Regex.IsMatch(sid.Value, @"\AS-1-5-80(?:-[0-9]+){5}\z"))
            throw new ArgumentException("Expected a dedicated service SID, not an account or service-group SID.");
        return sid;
    }

    // The eventual provisioner must obtain this SID from Windows for ServiceAccount.
    // Supplying a syntactically valid SID here does not establish that correspondence.
    public static byte[] CreateCandidateKeyDescriptor(string expectedServiceSid)
    {
        SecurityIdentifier serviceSid = RequireServiceSid(expectedServiceSid);
        RawAcl acl = new RawAcl(GenericAcl.AclRevision, 1);
        acl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed,
            GenericRead, serviceSid, false, null));
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(
            ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected
                | ControlFlags.SelfRelative,
            SystemSid, SystemSid, null, acl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    // Creation must keep the exact requested form; stored-key observations do not relax it.
    public static void RequireCandidateKeyDescriptor(string expectedServiceSid, byte[] bytes)
    {
        RequireKeyDescriptor(expectedServiceSid, bytes, false);
    }

    // Signing may also read the single stored form observed in sign-11. The flags and mask
    // are an exact pair, not independently interchangeable or an effective-rights calculation.
    public static void RequireStoredKeyDescriptor(string expectedServiceSid, byte[] bytes)
    {
        RequireKeyDescriptor(expectedServiceSid, bytes, true);
    }

    private static void RequireKeyDescriptor(string expectedServiceSid, byte[] bytes, bool stored)
    {
        SecurityIdentifier serviceSid = RequireServiceSid(expectedServiceSid);
        if (bytes == null || bytes.Length == 0 || bytes.Length > 65536)
            throw new ArgumentException("Expected a bounded security descriptor.");
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(bytes, 0);
        ControlFlags required = ControlFlags.DiscretionaryAclPresent
            | ControlFlags.DiscretionaryAclProtected | ControlFlags.SelfRelative;
        bool candidate = descriptor.ControlFlags == required;
        bool observedStored = stored && descriptor.ControlFlags == (required | ControlFlags.DiscretionaryAclAutoInherited);
        if ((!candidate && !observedStored) || descriptor.BinaryLength != bytes.Length
            || !SystemSid.Equals(descriptor.Owner) || !SystemSid.Equals(descriptor.Group)
            || descriptor.SystemAcl != null || descriptor.DiscretionaryAcl == null
            || descriptor.DiscretionaryAcl.Count != 1)
            throw new ArgumentException("Expected a protected SYSTEM-owned descriptor with one explicit service ACE.");
        CommonAce ace = descriptor.DiscretionaryAcl[0] as CommonAce;
        if (ace == null || ace.AceFlags != AceFlags.None || ace.IsCallback
            || ace.AceQualifier != AceQualifier.AccessAllowed || ace.AccessMask != (candidate ? GenericRead : StoredRead)
            || !serviceSid.Equals(ace.SecurityIdentifier) || ace.OpaqueLength != 0)
            throw new ArgumentException("Only the dedicated service may receive the required key-use mask.");
    }
}
