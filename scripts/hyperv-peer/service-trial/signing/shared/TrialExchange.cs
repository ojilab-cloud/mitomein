using System;
using System.Security.Cryptography;
using System.Text;

// What the service says about the one request. The numbers are the wire format.
internal enum TrialReplyStatus
{
    Unknown = 0,      // The key was reached, but its identity or release is not established.
    Signed = 1,       // Every check passed, one signature was made and the handles are closed.
    DifferentKey = 2, // The key has another fingerprint. Its handle is closed.
    Refused = 3,      // Not opened, or the requested key was refused. No handle is open.
}

// The fixed contract between the two programs of the trial: one request, one reply, no retry.
// The signed message can be used for nothing else: it shares its form with no product payload.
internal static class TrialExchange
{
    public const string PipeName = @"\\.\pipe\" + HyperVHostSetupPolicy.ServiceName;
    public const int FingerprintLength = 32, NonceLength = 32, SignatureLength = 64, PointLength = 65;
    public const int RequestLength = 8 + FingerprintLength + NonceLength;
    public const int ReplyLength = 8 + 1 + SignatureLength;
    private const string RequestHeader = "MTKEYRQ1", ReplyHeader = "MTKEYRP1";
    private const string Domain = "mitomein-hyperv-trial-signature-v1";

    public static byte[] Request(byte[] fingerprint, byte[] nonce)
    {
        Require(fingerprint.Length == FingerprintLength && nonce.Length == NonceLength);
        byte[] request = new byte[RequestLength];
        Encoding.ASCII.GetBytes(RequestHeader, 0, 8, request, 0);
        fingerprint.CopyTo(request, 8);
        nonce.CopyTo(request, 8 + FingerprintLength);
        return request;
    }

    public static void ParseRequest(byte[] request, out string fingerprint, out string nonce)
    {
        Require(request.Length == RequestLength && Encoding.ASCII.GetString(request, 0, 8) == RequestHeader);
        fingerprint = Hex(request, 8, FingerprintLength);
        nonce = Hex(request, 8 + FingerprintLength, NonceLength);
    }

    /// <param name="signature">Null for every status but Signed.</param>
    public static byte[] Reply(TrialReplyStatus status, byte[] signature)
    {
        Require((status == TrialReplyStatus.Signed) == (signature != null && signature.Length == SignatureLength));
        byte[] reply = new byte[ReplyLength];
        Encoding.ASCII.GetBytes(ReplyHeader, 0, 8, reply, 0);
        reply[8] = (byte)status;
        if (signature != null) signature.CopyTo(reply, 9);
        return reply;
    }

    // Throws for everything that Reply cannot have produced.
    public static TrialReplyStatus ParseReply(byte[] reply, out byte[] signature)
    {
        Require(reply.Length == ReplyLength && Encoding.ASCII.GetString(reply, 0, 8) == ReplyHeader
            && reply[8] <= (byte)TrialReplyStatus.Refused);
        TrialReplyStatus status = (TrialReplyStatus)reply[8];
        signature = new byte[SignatureLength];
        Buffer.BlockCopy(reply, 9, signature, 0, SignatureLength);
        if (status == TrialReplyStatus.Signed) return status;
        foreach (byte value in signature) Require(value == 0);
        signature = null;
        return status;
    }

    // Each side states the account from its own source: the service from Windows, the manager
    // from the approval.
    public static byte[] Message(string serviceSid, string fingerprint, string nonce)
    {
        return Encoding.ASCII.GetBytes("[\"" + Domain + "\",\"" + serviceSid + "\",\"" + fingerprint + "\",\"" + nonce + "\"]");
    }

    public static byte[] Sha256(byte[] value)
    {
        using (SHA256 sha = SHA256.Create()) return sha.ComputeHash(value);
    }

    public static string Hex(byte[] value, int offset, int length)
    {
        return BitConverter.ToString(value, offset, length).Replace("-", "").ToLowerInvariant();
    }

    public static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("The exchange condition is not met.");
    }
}
