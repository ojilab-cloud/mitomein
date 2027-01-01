using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

// Compiled instead of the product files of the same class names, so that PlatformHostKey.cs runs
// unchanged in the trial service but can reach only the trial key and sign only the trial message.
// A build with a product file and this one fails. The checks compare the copies with the originals.
public static class HyperVHostKeyInspection
{
    public const string ProviderName = "Microsoft Platform Crypto Provider";
    public const string KeyName = MachineKeyTrialTarget.KeyName;

    [StructLayout(LayoutKind.Sequential)]
    public struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint ReservedInterfaceType;
        public uint ReservedImplementationRevision;
    }

    public static byte[] PublicPointFromBlob(byte[] blob)
    {
        if (blob == null || blob.Length != 72 || BitConverter.ToUInt32(blob, 0) != 0x31534345
            || BitConverter.ToUInt32(blob, 4) != 32)
            throw new ArgumentException("Expected a 72-byte ECS1 P-256 public blob.");
        byte[] point = new byte[65];
        point[0] = 4;
        Buffer.BlockCopy(blob, 8, point, 1, 64);
        return point;
    }

    public static string FingerprintFromBlob(byte[] blob)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(PublicPointFromBlob(blob))).Replace("-", "").ToLowerInvariant();
    }
}

// The one message that this program can sign. PlatformHostKey takes it by this name.
internal sealed class GuestRegistrationObservation
{
    private readonly byte[] message;
    private GuestRegistrationObservation(byte[] message) { this.message = message; }

    public static GuestRegistrationObservation ForTrial(string serviceSid, string fingerprint, string nonce)
    {
        return new GuestRegistrationObservation(TrialExchange.Message(serviceSid, fingerprint, nonce));
    }

    public byte[] GetPayload() { return (byte[])message.Clone(); }
}

// Only so that PlatformHostKey compiles. Neither can be made, so no host registration is signed.
internal sealed class HostRegistrationChallenge
{
    private HostRegistrationChallenge() { }
}

internal sealed class HostRegistrationPayload
{
    private HostRegistrationPayload() { }

    public static HostRegistrationPayload Create(HostRegistrationChallenge challenge, PlatformHostKey key, Func<long> unixSeconds)
    {
        throw new NotSupportedException();
    }

    public byte[] GetPayload() { throw new NotSupportedException(); }
}
