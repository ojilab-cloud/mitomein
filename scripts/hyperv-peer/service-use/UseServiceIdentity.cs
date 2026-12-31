using System.Security.Principal;

// Only for the use-time path. Registration and the key checks keep ServiceIdentity, which
// refuses LocalSystem. This proves neither the SCM configuration nor the binary's provenance.
internal static class UseServiceIdentity
{
    /// <summary>True when this process runs as LocalSystem and the SID of the dedicated service
    /// is enabled in its token. Throws when Windows cannot resolve that SID.</summary>
    public static bool IsDedicatedSystemService()
    {
        SecurityIdentifier service = (SecurityIdentifier)new NTAccount(HyperVHostSetupPolicy.ServiceAccount)
            .Translate(typeof(SecurityIdentifier));
        using (WindowsIdentity self = WindowsIdentity.GetCurrent())
            return self.IsSystem && new WindowsPrincipal(self).IsInRole(service); // Needs an enabled SID.
    }
}
