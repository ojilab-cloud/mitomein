using System;
using System.ComponentModel;
using System.Threading;

// Joins accept, the inventory lookup, the observation and the response. It runs as the work
// of ServiceLifecycle, after the identity and provider checks. No product code constructs it
// and nothing supplies an approval: both need a path authenticated to the Human.
internal sealed class RegistrationWorker
{
    private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly GuestRegistrationApproval approval;
    private readonly int port;
    private readonly int connectionSeconds;
    private readonly Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign;
    private readonly Func<Guid, HyperVInventoryEntry> readInventory;

    /// <param name="approval">The only registration this worker can sign, at most once. Never
    /// taken from a guest or an arbitrary local process.</param>
    /// <param name="sign">Must do all its work inside the window it receives. Outliving that
    /// window or the stop limit ends the process instead of reporting STOPPED.</param>
    public RegistrationWorker(GuestRegistrationApproval approval, int port, int connectionSeconds,
        Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign)
        : this(approval, port, connectionSeconds, sign, ReadInventory) { }

    // The individual-registration entry may delegate one lookup to its approved elevated
    // launcher. The observation still checks this approval/accepted VM before calling it.
    public RegistrationWorker(GuestRegistrationApproval approval, int port, int connectionSeconds,
        Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign,
        Func<Guid, HyperVInventoryEntry> readInventory)
    {
        if (readInventory == null) throw new ArgumentNullException("readInventory");
        if (approval == null) throw new ArgumentNullException("approval");
        if (sign == null) throw new ArgumentNullException("sign");
        this.approval = approval;
        this.port = port;
        this.connectionSeconds = connectionSeconds;
        this.sign = sign;
        this.readInventory = readInventory;
    }

    /// <summary>Serves one connection at a time until stop. A refused guest does not end it.
    /// The approval does not outlive the run.</summary>
    public uint Run(CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        try { return Serve(stop, window); }
        finally { approval.Revoke(); }
    }

    private uint Serve(CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        WindowSigner signer = new WindowSigner(sign, window);
        HyperVRegistrationListener listener;
        try { listener = new HyperVRegistrationListener(port, connectionSeconds); }
        catch (Win32Exception) { return StopCode.RegistrationListenerUnavailable; }
        using (listener)
        {
            while (true)
            {
                HyperVRegistrationPeer peer;
                try { peer = listener.Accept(stop); }
                catch (OperationCanceledException) { return StopCode.None; }
                GuestRegistrationResult result = GuestRegistrationExchange.Answer(peer, approval, readInventory, UnixSeconds, signer);
                // Only a checked observation reaches the signer, so this is a host fault.
                if (result.Outcome == GuestRegistrationOutcome.SignerFailed) return StopCode.RegistrationSignerFailed;
            }
        }
    }

    // Gives the exchange, which knows no lifecycle, a signer that is tied to this run's window.
    private sealed class WindowSigner : IGuestRegistrationObservationSigner
    {
        private readonly Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign;
        private readonly ServiceLifecycle.SigningWindow window;
        public WindowSigner(Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign,
            ServiceLifecycle.SigningWindow window)
        {
            this.sign = sign;
            this.window = window;
        }
        public byte[] Sign(GuestRegistrationObservation observation)
        {
            return sign(window, observation);
        }
    }

    // A refused lookup throws; the exchange turns that into an Inventory refusal.
    private static HyperVInventoryEntry ReadInventory(Guid acceptedVmId)
    {
        return new HyperVInventoryEntry(RunningVmInventory.RequireRunning(acceptedVmId), "Running");
    }

    private static long UnixSeconds() { return (DateTime.UtcNow - Epoch).Ticks / TimeSpan.TicksPerSecond; }
}
