using System;
using System.Security.Principal;
using System.Threading;

// Use only as RegistrationWorker's per-registration callback. Observation.Create checks
// the approval, accepted VM, PoP and clock BEFORE it invokes this callback. An instance
// permits one lookup, so no second connection can reuse its result or request slot.
internal sealed class OnceRegistrationInventory
{
    private readonly string directory, nonce;
    private readonly Guid expectedVm;
    private readonly int waitSeconds;
    private int spent;

    internal OnceRegistrationInventory(string workDirectory, Guid expectedVmId, string nonce, int waitSeconds)
    {
        InventoryOnceFiles.Require(expectedVmId != Guid.Empty && waitSeconds >= 1 && waitSeconds <= 120);
        directory = workDirectory;
        expectedVm = expectedVmId;
        this.nonce = nonce;
        this.waitSeconds = waitSeconds;
    }

    internal HyperVInventoryEntry Read(Guid acceptedVmId)
    {
        InventoryOnceFiles.Require(acceptedVmId == expectedVm && Interlocked.Exchange(ref spent, 1) == 0);
        SecurityIdentifier account;
        InventoryOnceFiles.Require(ServiceIdentity.Check(out account) == StopCode.None && account != null);
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            InventoryOnceFiles.Require(identity.ImpersonationLevel == TokenImpersonationLevel.None && account.Equals(identity.User));
        using (InventoryOnceFiles files = new InventoryOnceFiles(directory, expectedVm, nonce, false))
        {
            files.SendRequest();
            files.WaitRunning(waitSeconds);
        }
        return new HyperVInventoryEntry(acceptedVmId, "Running");
    }
}
