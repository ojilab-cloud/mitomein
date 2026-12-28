using System;
using System.Text;

public enum GuestRegistrationOutcome { Answered, Malformed, Refused, Disconnected, TimedOut, Stopped, SignerFailed }

/// <summary>Host-local result without packet, configuration or VM values.</summary>
public sealed class GuestRegistrationResult
{
    public GuestRegistrationOutcome Outcome { get; private set; }
    /// <summary>Set only when Outcome is Refused.</summary>
    public GuestRegistrationRefusal? Refusal { get; private set; }
    internal GuestRegistrationResult(GuestRegistrationOutcome outcome, GuestRegistrationRefusal? refusal = null)
    {
        Outcome = outcome;
        Refusal = refusal;
    }
}

/// <summary>The signing boundary. Implementations sign observation.GetPayload() with
/// the registered host key (P-256 ECDSA/SHA-256) and return 64 bytes of P1363 r || s.
/// They must not offer an entry point for other bytes or hashes.</summary>
public interface IGuestRegistrationObservationSigner
{
    byte[] Sign(GuestRegistrationObservation observation);
}

public static class GuestRegistrationExchange
{
    private const string RequestHeader = "mitomein-hyperv-guest-registration-request-v1\n";
    private const string ResponseHeader = "mitomein-hyperv-guest-registration-response-v1\n";
    private const int MaximumPopPayload = 16384, PopSignature = 4412, MaximumObservation = 4096, ObservationSignature = 64;

    /// <summary>Handles the single request of one connection and always closes it.
    /// Once the approval is spent, a failed signature or a lost response does not restore it.
    /// A refusal sends no response bytes. Answered means written to the socket, not
    /// received by the guest.</summary>
    /// <param name="readInventory">Fresh host lookup by accepted VM ID. A throw or null is
    /// an unknown state and refuses. It must bound its own duration.</param>
    public static GuestRegistrationResult Answer(HyperVRegistrationPeer peer, GuestRegistrationApproval approval,
        Func<Guid, HyperVInventoryEntry> readInventory, Func<long> unixSeconds, IGuestRegistrationObservationSigner signer)
    {
        if (peer == null) throw new ArgumentNullException("peer");
        using (peer)
        {
            if (approval == null) throw new ArgumentNullException("approval");
            if (readInventory == null) throw new ArgumentNullException("readInventory");
            if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
            if (signer == null) throw new ArgumentNullException("signer");
            try
            {
                Require(string.Equals(ReadText(peer, RequestHeader.Length), RequestHeader, StringComparison.Ordinal));
                byte[] size = Read(peer, 2);
                int length = size[0] << 8 | size[1];
                Require(length >= 1 && length <= MaximumPopPayload);
                string popPayload = ReadText(peer, length), popSignature = ReadText(peer, PopSignature);
                Require(peer.Receive(new byte[1], 0, 1) == 0);

                peer.RequireLive();
                GuestRegistrationObservation observation = GuestRegistrationObservation.Create(
                    approval, peer.VmId, popPayload, popSignature, id => Known(readInventory, id), unixSeconds);
                peer.RequireLive();
                byte[] signature = Sign(signer, observation);
                // Not a signer failure: a guest may choose a challenge that is about to expire.
                observation.RequireCurrent(unixSeconds());
                peer.Send(Respond(observation, signature));
                return new GuestRegistrationResult(GuestRegistrationOutcome.Answered);
            }
            catch (GuestRegistrationRefusedException refused)
            {
                return new GuestRegistrationResult(GuestRegistrationOutcome.Refused, refused.Refusal);
            }
            catch (RegistrationConnectionException ended) { return new GuestRegistrationResult(ended.Outcome); }
        }
    }

    private static HyperVInventoryEntry Known(Func<Guid, HyperVInventoryEntry> readInventory, Guid id)
    {
        try { return readInventory(id); }
        catch (Exception) { return null; }
    }

    private static byte[] Sign(IGuestRegistrationObservationSigner signer, GuestRegistrationObservation observation)
    {
        byte[] signature;
        try { signature = signer.Sign(observation); }
        catch (Exception) { signature = null; }
        if (signature == null || signature.Length != ObservationSignature)
            throw new RegistrationConnectionException(GuestRegistrationOutcome.SignerFailed);
        return signature;
    }

    private static byte[] Respond(GuestRegistrationObservation observation, byte[] signature)
    {
        byte[] header = Encoding.ASCII.GetBytes(ResponseHeader), payload = observation.GetPayload();
        // Unreachable with the current trust limits; Broker would reject a longer payload.
        if (payload.Length > MaximumObservation) throw new InvalidOperationException("Oversized observation.");
        byte[] response = new byte[header.Length + 2 + payload.Length + signature.Length];
        header.CopyTo(response, 0);
        response[header.Length] = (byte)(payload.Length >> 8);
        response[header.Length + 1] = (byte)payload.Length;
        payload.CopyTo(response, header.Length + 2);
        signature.CopyTo(response, header.Length + 2 + payload.Length);
        return response;
    }

    private static byte[] Read(HyperVRegistrationPeer peer, int length)
    {
        byte[] bytes = new byte[length];
        for (int read = 0; read < length;)
        {
            int count = peer.Receive(bytes, read, length - read);
            if (count == 0) throw new RegistrationConnectionException(GuestRegistrationOutcome.Disconnected);
            read += count;
        }
        return bytes;
    }

    // Non-ASCII bytes become '?', which neither the header nor Base64url accepts.
    private static string ReadText(HyperVRegistrationPeer peer, int length)
    {
        return Encoding.ASCII.GetString(Read(peer, length));
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new RegistrationConnectionException(GuestRegistrationOutcome.Malformed);
    }
}
