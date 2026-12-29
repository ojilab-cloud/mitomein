using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

// Asks the service for its one signature and verifies it with the point that the manager read from
// the handle of the creation. Never throws and never asks twice.
internal static class TrialKeyExchange
{
    /// <returns>Signed only for a signature that verifies here. Refused only if the service was
    /// not asked or said so. Whatever is missing, late or malformed is Unknown.</returns>
    public static TrialReplyStatus Ask(TrialPipeServer pipe, string fingerprint, byte[] point)
    {
        // The service may still be at work for the first request.
        if (pipe.ExchangeAttempted) return TrialReplyStatus.Unknown;
        byte[] request;
        string nonceText;
        try
        {
            TrialExchange.Require(point != null && point.Length == TrialExchange.PointLength && point[0] == 4);
            byte[] digest = TrialExchange.Sha256(point), nonce = new byte[TrialExchange.NonceLength];
            TrialExchange.Require(string.Equals(TrialExchange.Hex(digest, 0, digest.Length), fingerprint, StringComparison.Ordinal));
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(nonce);
            nonceText = TrialExchange.Hex(nonce, 0, nonce.Length);
            request = TrialExchange.Request(digest, nonce);
            pipe.RequireReady();
        }
        // The service opens a key only for a request, and it has not been sent one.
        catch (Exception) { return TrialReplyStatus.Refused; }

        try
        {
            byte[] signature;
            TrialReplyStatus status = TrialExchange.ParseReply(pipe.Exchange(request), out signature);
            if (status != TrialReplyStatus.Signed) return status;
            byte[] hash = TrialExchange.Sha256(TrialExchange.Message(HostPreflight.ServiceSid, fingerprint, nonceText));
            // A claim that does not verify leaves nothing else in the reply to rely on.
            return SignatureCheck.Verifies(point, hash, signature) ? TrialReplyStatus.Signed : TrialReplyStatus.Unknown;
        }
        catch (Exception) { return TrialReplyStatus.Unknown; }
    }
}

// Public key operations of the software provider only.
internal static class SignatureCheck
{
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int BCryptOpenAlgorithmProvider(out AlgorithmHandle algorithm, string name, string implementation, int flags);
    [DllImport("bcrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int BCryptImportKeyPair(AlgorithmHandle algorithm, IntPtr importKey, string type, out PublicKeyHandle key, byte[] input, int length, int flags);
    [DllImport("bcrypt.dll", ExactSpelling = true)]
    private static extern int BCryptVerifySignature(PublicKeyHandle key, IntPtr padding, byte[] hash, int hashLength, byte[] signature, int length, int flags);
    [DllImport("bcrypt.dll", ExactSpelling = true)]
    private static extern int BCryptDestroyKey(IntPtr key);
    [DllImport("bcrypt.dll", ExactSpelling = true)]
    private static extern int BCryptCloseAlgorithmProvider(IntPtr algorithm, int flags);

    private sealed class AlgorithmHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public AlgorithmHandle() : base(true) { }
        protected override bool ReleaseHandle() { return BCryptCloseAlgorithmProvider(handle, 0) == 0; }
    }

    private sealed class PublicKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public PublicKeyHandle() : base(true) { }
        protected override bool ReleaseHandle() { return BCryptDestroyKey(handle) == 0; }
    }

    /// <param name="point">The uncompressed P-256 point, 65 bytes.</param>
    /// <param name="signature">P1363 r || s, 64 bytes.</param>
    public static bool Verifies(byte[] point, byte[] hash, byte[] signature)
    {
        byte[] blob = new byte[72];
        BitConverter.GetBytes(0x31534345).CopyTo(blob, 0); // BCRYPT_ECDSA_PUBLIC_P256_MAGIC
        BitConverter.GetBytes(32).CopyTo(blob, 4);
        Buffer.BlockCopy(point, 1, blob, 8, 64);
        AlgorithmHandle algorithm;
        int status = BCryptOpenAlgorithmProvider(out algorithm, "ECDSA_P256", "Microsoft Primitive Provider", 0);
        using (algorithm)
        {
            if (status != 0 || algorithm.IsInvalid) return false;
            PublicKeyHandle key;
            status = BCryptImportKeyPair(algorithm, IntPtr.Zero, "ECCPUBLICBLOB", out key, blob, blob.Length, 0);
            using (key)
                return status == 0 && !key.IsInvalid
                    && BCryptVerifySignature(key, IntPtr.Zero, hash, hash.Length, signature, signature.Length, 0) == 0;
        }
    }
}
