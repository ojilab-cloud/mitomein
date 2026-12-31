using System;
using System.IO;
using System.Text;
using System.Threading;

/// <summary>Receives one use-time request over AF_HYPERV for one binding attempt. Construction
/// creates the listening socket. It shares the port of the registration service, so the two must
/// not run together; the header keeps a request for one from being read by the other.</summary>
internal sealed class UseRequestListener : IGuestRuntimeListener
{
    internal const int Port = 50116;
    private const string Header = "mitomein-hyperv-guest-use-request-v1\n";
    private const int ConnectionSeconds = 20, MaximumBody = 16384;

    private readonly Guid vmId;
    private readonly CancellationToken stop;
    private readonly HyperVRegistrationListener listener;

    /// <param name="vmId">The registered VM. Any other peer ends the attempt unread.</param>
    /// <param name="stop">Service stop and the time limit of the whole attempt.</param>
    public UseRequestListener(Guid vmId, CancellationToken stop)
    {
        this.vmId = vmId;
        this.stop = stop;
        listener = new HyperVRegistrationListener(Port, ConnectionSeconds);
    }

    /// <summary>Accepts one connection and reads: header, request deadline (8 bytes), body length
    /// (2 bytes), body, end of stream. Integers are big-endian. Nothing is ever sent back.</summary>
    public GuestRuntimeReception Receive()
    {
        using (HyperVRegistrationPeer peer = listener.Accept(stop))
        {
            Require(peer.VmId == vmId);
            Require(string.Equals(Encoding.ASCII.GetString(Read(peer, Header.Length)), Header, StringComparison.Ordinal));
            byte[] numbers = Read(peer, 10);
            long expiresAt = 0;
            for (int i = 0; i < 8; i++) expiresAt = expiresAt << 8 | numbers[i];
            int length = numbers[8] << 8 | numbers[9];
            Require(length >= 1 && length <= MaximumBody);
            byte[] body = Read(peer, length);
            Require(peer.Receive(new byte[1], 0, 1) == 0);
            return new GuestRuntimeReception(peer.VmId, body, expiresAt);
        }
    }

    public void Dispose() { listener.Dispose(); }

    private static byte[] Read(HyperVRegistrationPeer peer, int length)
    {
        byte[] bytes = new byte[length];
        for (int read = 0; read < length;)
        {
            int count = peer.Receive(bytes, read, length - read);
            Require(count > 0);
            read += count;
        }
        return bytes;
    }

    // GuestRuntimeBinding reports every failure here as Reception, so no reason is carried.
    private static void Require(bool condition) { if (!condition) throw new InvalidDataException(); }
}
