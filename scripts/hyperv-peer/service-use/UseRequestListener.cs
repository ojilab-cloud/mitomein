using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

/// <summary>Accepts use-time requests over AF_HYPERV, one per connection. Construction creates the
/// listening socket, which may serve any number of requests. It shares the port of the registration
/// service, so the two must not run together; the header keeps a request for one from being read by
/// the other.</summary>
internal sealed class UseRequestListener : IDisposable
{
    internal const int Port = 50116;
    // Covers everything from accept to the response, including the lookups and the signature.
    private const int ConnectionSeconds = 20;

    private readonly Guid vmId;
    private readonly CancellationToken stop;
    private readonly HyperVRegistrationListener listener;

    /// <param name="vmId">The registered VM. Connections of any other peer are closed unanswered.</param>
    /// <param name="stop">Ends the wait and every transfer of an accepted connection.</param>
    public UseRequestListener(Guid vmId, CancellationToken stop)
    {
        this.vmId = vmId;
        this.stop = stop;
        listener = new HyperVRegistrationListener(Port, ConnectionSeconds);
    }

    /// <summary>Waits for the next connection of the registered VM. The caller disposes it.</summary>
    /// <exception cref="OperationCanceledException">Stopped while waiting.</exception>
    /// <exception cref="System.ComponentModel.Win32Exception">The listener failed; do not accept again.</exception>
    public UseRequestConnection Accept()
    {
        while (true)
        {
            HyperVRegistrationPeer peer = listener.Accept(stop);
            if (peer.VmId == vmId) return new UseRequestConnection(peer);
            peer.Dispose();
        }
    }

    public void Dispose() { listener.Dispose(); }
}

/// <summary>One accepted connection. Integers are big-endian. A refusal is a close without a
/// response; the guest may have received nonces by then, which carry no meaning.</summary>
internal sealed class UseRequestConnection : IGuestRuntimeConnection, IDisposable
{
    private const string RequestHeader = "mitomein-hyperv-guest-use-request-v2\n";
    private const string ResponseHeader = "mitomein-hyperv-guest-use-response-v2\n";
    private const int NonceLength = 32, MaximumBody = 16384, MaximumPayload = 2048, SignatureLength = 64;

    private readonly HyperVRegistrationPeer peer;

    internal UseRequestConnection(HyperVRegistrationPeer peer) { this.peer = peer; }

    public Guid PeerVmId { get { return peer.VmId; } }

    /// <summary>Sends a new nonce, then reads: header, that nonce, request deadline (8 bytes), body
    /// length (2 bytes), body. The guest keeps its direction open.</summary>
    public GuestRuntimeReception Receive()
    {
        byte[] nonce = SendNonce();
        Require(string.Equals(Encoding.ASCII.GetString(Read(RequestHeader.Length)), RequestHeader, StringComparison.Ordinal));
        RequireNonce(nonce);
        byte[] numbers = Read(10);
        long expiresAt = 0;
        for (int i = 0; i < 8; i++) expiresAt = expiresAt << 8 | numbers[i];
        int length = numbers[8] << 8 | numbers[9];
        Require(length >= 1 && length <= MaximumBody);
        return new GuestRuntimeReception(Read(length), expiresAt);
    }

    /// <summary>Sends another new nonce and requires exactly that nonce and the end of the guest's
    /// direction. Bytes sent ahead of it, such as a second request, cannot match.</summary>
    public void Confirm()
    {
        RequireNonce(SendNonce());
        Require(peer.Receive(new byte[1], 0, 1) == 0);
    }

    /// <summary>Sends: header, payload length (2 bytes), payload, signature. Returning means written
    /// to the socket, not received by the guest.</summary>
    public void Respond(byte[] payload, byte[] signature)
    {
        Require(payload.Length >= 1 && payload.Length <= MaximumPayload && signature.Length == SignatureLength);
        byte[] response = new byte[ResponseHeader.Length + 2 + payload.Length + SignatureLength];
        Encoding.ASCII.GetBytes(ResponseHeader).CopyTo(response, 0);
        response[ResponseHeader.Length] = (byte)(payload.Length >> 8);
        response[ResponseHeader.Length + 1] = (byte)payload.Length;
        payload.CopyTo(response, ResponseHeader.Length + 2);
        signature.CopyTo(response, ResponseHeader.Length + 2 + payload.Length);
        peer.Send(response);
    }

    public void Dispose() { peer.Dispose(); }

    private byte[] SendNonce()
    {
        byte[] nonce = new byte[NonceLength];
        using (RandomNumberGenerator source = RandomNumberGenerator.Create()) source.GetBytes(nonce);
        peer.Send(nonce);
        return nonce;
    }

    private void RequireNonce(byte[] nonce)
    {
        byte[] returned = Read(NonceLength);
        for (int i = 0; i < NonceLength; i++) Require(returned[i] == nonce[i]);
    }

    private byte[] Read(int length)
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

    // GuestRuntimeBinding reports every failure here as Reception or Response, so no reason is carried.
    private static void Require(bool condition) { if (!condition) throw new InvalidDataException(); }
}
