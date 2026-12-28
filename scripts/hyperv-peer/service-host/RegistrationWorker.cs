using System;
using System.ComponentModel;
using System.Threading;

// Joins accept, the inventory lookup, the observation and the response. It runs as the work
// of ServiceLifecycle, after the identity and provider checks. No product code constructs it
// and no signer implementation exists: both need a key and settings approved by the Human.
internal sealed class RegistrationWorker
{
    private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly GuestRegistrationTrust trust;
    private readonly int port;
    private readonly int connectionSeconds;
    private readonly IGuestRegistrationObservationSigner signer;

    /// <param name="trust">Fixed at configuration time, never taken from a request.</param>
    /// <param name="signer">Called only inside the signing window of the service. Outliving
    /// that window or the stop limit ends the process instead of reporting STOPPED.</param>
    public RegistrationWorker(GuestRegistrationTrust trust, int port, int connectionSeconds,
        IGuestRegistrationObservationSigner signer)
    {
        if (trust == null) throw new ArgumentNullException("trust");
        if (signer == null) throw new ArgumentNullException("signer");
        this.trust = trust;
        this.port = port;
        this.connectionSeconds = connectionSeconds;
        this.signer = signer;
    }

    /// <summary>Serves one connection at a time until stop. A refused guest does not end it.</summary>
    public uint Run(CancellationToken stop, SigningWindow signing)
    {
        WatchedSigner watched = new WatchedSigner(signer, signing);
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
                GuestRegistrationResult result = GuestRegistrationExchange.Answer(peer, trust, ReadInventory, UnixSeconds, watched);
                // Only a checked observation reaches the signer, so this is a host fault.
                if (result.Outcome == GuestRegistrationOutcome.SignerFailed) return StopCode.RegistrationSignerFailed;
            }
        }
    }

    private sealed class WatchedSigner : IGuestRegistrationObservationSigner
    {
        private readonly IGuestRegistrationObservationSigner signer;
        private readonly SigningWindow signing;
        public WatchedSigner(IGuestRegistrationObservationSigner signer, SigningWindow signing)
        {
            this.signer = signer;
            this.signing = signing;
        }
        public byte[] Sign(GuestRegistrationObservation observation)
        {
            return signing.Run(delegate { return signer.Sign(observation); });
        }
    }

    // A refused lookup throws; the exchange turns that into an Inventory refusal.
    private static HyperVInventoryEntry ReadInventory(Guid acceptedVmId)
    {
        return new HyperVInventoryEntry(RunningVmInventory.RequireRunning(acceptedVmId), "Running");
    }

    private static long UnixSeconds() { return (DateTime.UtcNow - Epoch).Ticks / TimeSpan.TicksPerSecond; }
}
