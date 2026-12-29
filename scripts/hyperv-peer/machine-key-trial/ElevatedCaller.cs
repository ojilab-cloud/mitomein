using System;
using System.Security.Principal;

// The trial expects an administrator who has already elevated. It never elevates, and it refuses
// SYSTEM, which could open the key whatever its DACL says.
internal static class ElevatedCaller
{
    public static bool IsAllowed()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return false;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            return !identity.IsSystem && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
