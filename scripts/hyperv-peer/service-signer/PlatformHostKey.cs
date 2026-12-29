using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal enum HostSignerRefusal { Configuration, Identity, Provider, Key, Property, Access, Tpm, PublicKey, Signature, Release }

// What the public point behind the refused key handle said, whatever the refusal was for.
// Unconfirmed if no key was opened, its point was not readable, or a handle was not released.
internal enum HostSignerKeyMatch { Unconfirmed, Different, Registered }

// Carries only the refused boundary and the match, never key, token or payload values.
internal sealed class HostSignerRefusedException : Exception
{
    public HostSignerRefusal Refusal { get; private set; }
    // Anything but Unconfirmed also promises that the key and provider handles were released.
    public HostSignerKeyMatch KeyMatch { get; private set; }
    public HostSignerRefusedException(HostSignerRefusal refusal, HostSignerKeyMatch keyMatch = HostSignerKeyMatch.Unconfirmed)
        : base("Host signing refused: " + refusal) { Refusal = refusal; KeyMatch = keyMatch; }
}

// The existing fixed machine key, opened and checked for one signature. An instance exists only
// while its handle is open and every check on that handle has passed, so a protection report
// cannot be stated without the key. It cannot create, change, delete or privately export a key.
// Only the typed Sign methods are reachable; no method accepts a hash or other bytes to sign.
// Both open the key inside a signing window, which only a running ServiceLifecycle hands out.
internal sealed class PlatformHostKey
{
    private const int Silent = 0x40, Machine = 0x20, OwnerGroupDacl = 1 | 2 | 4;
    private const uint HardwareImplementation = 1, SoftwareImplementation = 2, SignOnly = 2, Tpm20 = 2;
    private const int MaximumProperty = 1024, PublicBlobLength = 72, SignatureLength = 64;
    private const string PublicBlob = "ECCPUBLICBLOB";

    // Base64url of the uncompressed public point.
    public string EncodedPoint { get; private set; }
    // JSON array defined by the host registration contract. Claims of the trusted Windows host,
    // not a TPM attestation.
    public string ProtectionReport { get; private set; }

    private readonly StorageHandle handle;
    private readonly byte[] publicBlob;

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(out StorageHandle provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenKey(StorageHandle provider, out StorageHandle key, string name, int legacy, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptGetProperty(StorageHandle handle, string name, [Out] byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptExportKey(StorageHandle key, IntPtr exportKey, string type, IntPtr parameters, [Out] byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptSignHash(StorageHandle key, IntPtr padding, byte[] hash, int hashLength, [Out] byte[] signature, int length, out int written, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFreeObject(IntPtr handle);
    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsi_GetDeviceInfo(uint size, ref HyperVHostKeyInspection.TpmDeviceInfo info);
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

    private sealed class StorageHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private bool releaseFailed;
        public StorageHandle() : base(true) { }
        protected override bool ReleaseHandle()
        {
            releaseFailed = NCryptFreeObject(handle) != 0;
            return !releaseFailed;
        }

        // Dispose alone hides a failed release. This refusal replaces the result or the earlier one.
        public void Release()
        {
            Dispose();
            Require(!releaseFailed, HostSignerRefusal.Release);
        }
    }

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

    public static byte[] Sign(ServiceLifecycle.SigningWindow window, string fingerprint, GuestRegistrationObservation observation)
    {
        return Sign(window, fingerprint, delegate { return observation.GetPayload(); });
    }

    /// <param name="signed">The payload that carries the report of the handle that signed it.</param>
    public static byte[] Sign(ServiceLifecycle.SigningWindow window, string fingerprint, HostRegistrationChallenge challenge,
        Func<long> unixSeconds, out HostRegistrationPayload signed)
    {
        HostRegistrationPayload payload = null;
        byte[] signature = Sign(window, fingerprint, delegate(PlatformHostKey key)
        {
            payload = HostRegistrationPayload.Create(challenge, key, unixSeconds);
            return payload.GetPayload();
        });
        signed = payload;
        return signature;
    }

    /// <summary>Lowercase hex SHA-256 of the uncompressed public point.</summary>
    public static string RequireFingerprint(string value)
    {
        Require(value != null && Regex.IsMatch(value, @"\A[0-9a-f]{64}\z"), HostSignerRefusal.Configuration);
        return value;
    }

    private static byte[] Sign(ServiceLifecycle.SigningWindow window, string fingerprint, Func<PlatformHostKey, byte[]> createPayload)
    {
        if (window == null) throw new ArgumentNullException("window");
        return window.Run(delegate { return OpenAndSign(fingerprint, createPayload); });
    }

    private static byte[] OpenAndSign(string fingerprint, Func<PlatformHostKey, byte[]> createPayload)
    {
        SecurityIdentifier account;
        Require(ServiceIdentity.Check(out account) == StopCode.None && account != null, HostSignerRefusal.Identity);

        StorageHandle provider;
        int status = NCryptOpenStorageProvider(out provider, HyperVHostKeyInspection.ProviderName, 0);
        try
        {
            Require(status == 0 && !provider.IsInvalid, HostSignerRefusal.Provider);
            uint implementation = ReadDword(provider, "Impl Type");
            bool hardware = (implementation & (HardwareImplementation | SoftwareImplementation)) == HardwareImplementation;
            Require(hardware, HostSignerRefusal.Provider);

            StorageHandle handle;
            status = NCryptOpenKey(provider, out handle, HyperVHostKeyInspection.KeyName, 0, Machine | Silent);
            try
            {
                Require(status == 0 && !handle.IsInvalid, HostSignerRefusal.Key);
                return CheckAndSign(handle, hardware, account, fingerprint, createPayload);
            }
            finally { handle.Release(); }
        }
        finally { provider.Release(); }
    }

    // Reads the public point before any check can refuse, so that every refusal tells whose key it was.
    private static byte[] CheckAndSign(StorageHandle handle, bool hardware, SecurityIdentifier account, string fingerprint,
        Func<PlatformHostKey, byte[]> createPayload)
    {
        byte[] blob;
        HostSignerKeyMatch match = ReadPublicBlob(handle, fingerprint, out blob);
        try
        {
            PlatformHostKey key = new PlatformHostKey(handle, hardware, account, match, blob);
            return key.SignChecked(createPayload(key));
        }
        catch (HostSignerRefusedException refused) { throw new HostSignerRefusedException(refused.Refusal, match); }
    }

    // The attributes are the provider's own claims about this handle. They neither attest that the
    // key was created in this TPM nor distinguish a physical TPM from a virtual one.
    private PlatformHostKey(StorageHandle key, bool hardware, SecurityIdentifier account, HostSignerKeyMatch match, byte[] blob)
    {
        handle = key;
        uint exportPolicy = ReadDword(key, "Export Policy"), usage = ReadDword(key, "Key Usage");
        bool machine = ReadDword(key, "Key Type") == Machine;
        Require(machine && exportPolicy == 0 && usage == SignOnly, HostSignerRefusal.Property);

        bool restricted = IsRestricted(ReadProperty(key, "Security Descr", OwnerGroupDacl), account);
        Require(restricted, HostSignerRefusal.Access);

        // A TPM 2.0 object name is its SHA-256 algorithm ID (0x000B) followed by the digest.
        byte[] name = ReadProperty(key, "PCP_TPM2BNAME", 0);
        bool named = name.Length == 34 && name[0] == 0 && name[1] == 0x0b;
        Require(named, HostSignerRefusal.Tpm);
        uint localTpm = ReadLocalTpmVersion();
        Require(localTpm == Tpm20, HostSignerRefusal.Tpm);

        Require(match == HostSignerKeyMatch.Registered, HostSignerRefusal.PublicKey);
        publicBlob = blob;
        EncodedPoint = Encode(HyperVHostKeyInspection.PublicPointFromBlob(publicBlob));
        ProtectionReport = "[\"windows-pcp-tpm2-v1\",\"" + HyperVHostKeyInspection.ProviderName + "\"," + Json(hardware) + ","
            + Json(localTpm) + "," + Json(named) + "," + Json(machine) + "," + Json(exportPolicy) + "," + Json(usage) + ","
            + Json(restricted) + "]";
    }

    private byte[] SignChecked(byte[] payload)
    {
        byte[] hash, signature = new byte[SignatureLength];
        using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(payload);
        int written;
        int status = NCryptSignHash(handle, IntPtr.Zero, hash, hash.Length, signature, signature.Length, out written, Silent);
        Require(status == 0 && written == SignatureLength && Verifies(publicBlob, hash, signature), HostSignerRefusal.Signature);
        return signature;
    }

    // A fact about the local device, not about the key: no API ties it to the key handle.
    private static uint ReadLocalTpmVersion()
    {
        HyperVHostKeyInspection.TpmDeviceInfo device = new HyperVHostKeyInspection.TpmDeviceInfo { StructVersion = Tpm20 };
        Require(Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(HyperVHostKeyInspection.TpmDeviceInfo)), ref device) == 0,
            HostSignerRefusal.Tpm);
        return device.TpmVersion;
    }

    private static bool IsRestricted(byte[] descriptor, SecurityIdentifier account)
    {
        try { HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(account.Value, descriptor); return true; }
        catch (Exception) { return false; }
    }

    private static HostSignerKeyMatch ReadPublicBlob(StorageHandle key, string fingerprint, out byte[] blob)
    {
        blob = new byte[PublicBlobLength];
        int written;
        int status = NCryptExportKey(key, IntPtr.Zero, PublicBlob, IntPtr.Zero, blob, blob.Length, out written, Silent);
        if (status != 0 || written != blob.Length) return HostSignerKeyMatch.Unconfirmed;
        string actual;
        try { actual = HyperVHostKeyInspection.FingerprintFromBlob(blob); }
        catch (ArgumentException) { return HostSignerKeyMatch.Unconfirmed; }
        return string.Equals(actual, fingerprint, StringComparison.Ordinal) ? HostSignerKeyMatch.Registered : HostSignerKeyMatch.Different;
    }

    public static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string Json(bool value) { return value ? "true" : "false"; }
    private static string Json(uint value) { return value.ToString(CultureInfo.InvariantCulture); }

    // Uses the software provider and the registered public key, not the handle that signed.
    private static bool Verifies(byte[] publicBlob, byte[] hash, byte[] signature)
    {
        AlgorithmHandle algorithm;
        int status = BCryptOpenAlgorithmProvider(out algorithm, "ECDSA_P256", "Microsoft Primitive Provider", 0);
        using (algorithm)
        {
            if (status != 0 || algorithm.IsInvalid) return false;
            PublicKeyHandle key;
            status = BCryptImportKeyPair(algorithm, IntPtr.Zero, PublicBlob, out key, publicBlob, publicBlob.Length, 0);
            using (key)
                return status == 0 && !key.IsInvalid
                    && BCryptVerifySignature(key, IntPtr.Zero, hash, hash.Length, signature, signature.Length, 0) == 0;
        }
    }

    private static uint ReadDword(StorageHandle handle, string name)
    {
        byte[] value = ReadProperty(handle, name, 0);
        Require(value.Length == 4, HostSignerRefusal.Property);
        return BitConverter.ToUInt32(value, 0);
    }

    private static byte[] ReadProperty(StorageHandle handle, string name, int flags)
    {
        byte[] value = new byte[MaximumProperty];
        int written;
        int status = NCryptGetProperty(handle, name, value, value.Length, out written, flags | Silent);
        Require(status == 0 && written > 0 && written <= value.Length, HostSignerRefusal.Property);
        Array.Resize(ref value, written);
        return value;
    }

    private static void Require(bool condition, HostSignerRefusal refusal)
    {
        if (!condition) throw new HostSignerRefusedException(refusal);
    }
}
