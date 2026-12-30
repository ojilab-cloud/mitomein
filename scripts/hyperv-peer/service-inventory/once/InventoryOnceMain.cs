using System;
using System.Globalization;
using System.Security.Principal;

// A short-lived companion for one already-approved registration. No elevation, privilege
// enablement, process/service launch, repair, resource creation or arbitrary WMI query.
internal static class InventoryOnceMain
{
    public static int Main(string[] args)
    {
        try
        {
            InventoryOnceFiles.Require(Environment.OSVersion.Platform == PlatformID.Win32NT && IntPtr.Size == 8 && args.Length == 4);
            Guid vm;
            int waitSeconds;
            InventoryOnceFiles.Require(Guid.TryParseExact(args[1], "D", out vm) && vm != Guid.Empty && args[1] == vm.ToString("D"));
            InventoryOnceFiles.Require(int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out waitSeconds)
                && waitSeconds >= 1 && waitSeconds <= 120);
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                InventoryOnceFiles.Require(!identity.IsSystem && identity.ImpersonationLevel == TokenImpersonationLevel.None
                    && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator));
            using (InventoryOnceFiles files = new InventoryOnceFiles(args[0], vm, args[2], true))
            {
                files.WaitRequest(waitSeconds);
                files.BeginResponse();
                bool running = false;
                try { running = RunningVmInventory.RequireRunning(vm) == vm; }
                catch (Exception) { /* An unknown/refused observation is never Running. */ }
                files.SendResponse(running);
                Console.WriteLine(running ? "Running" : "Refused");
                return running ? 0 : 1;
            }
        }
        catch (Exception)
        {
            Console.Error.WriteLine("The one inventory exchange was refused or did not complete. No retry.");
            return 2;
        }
    }
}
