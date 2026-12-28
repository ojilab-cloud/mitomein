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
    private readonly Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign;

    /// <param name="trust">Fixed at configuration time, never taken from a request.</param>
    /// <param name="sign">Must do all its work inside the window it receives. Outliving that
    /// window or the stop limit ends the process instead of reporting STOPPED.</param>
    public RegistrationWorker(GuestRegistrationTrust trust, int port, int connectionSeconds,
        Func<ServiceLifecycle.SigningWindow, GuestRegistrationObservation, byte[]> sign)
    {
        if (trust == null) throw new ArgumentNullException("trust");
        if (sign == null) throw new ArgumentNullException("sign");
        this.trust = trust;
        this.port = port;
        this.connectionSeconds = connectionSeconds;
        this.sign = sign;
    }

    /// <summary>Serves one connection at a time until stop. A refused guest does not end it.</summary>
    public uint Run(CancellationToken stop, ServiceLifecycle.SigningWindow window)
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
                GuestRegistrationResult result = GuestRegistrationExchange.Answer(peer, trust, ReadInventory, UnixSeconds, signer);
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
