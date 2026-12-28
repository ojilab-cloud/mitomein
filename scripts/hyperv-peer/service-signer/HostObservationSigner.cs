using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal enum HostSignerRefusal { Configuration, Identity, Provider, Key, Property, Access, Tpm, PublicKey, Signature }

// Carries only the refused boundary, never key, token or payload values.
internal sealed class HostSignerRefusedException : Exception
{
    public HostSignerRefusal Refusal { get; private set; }
    public HostSignerRefusedException(HostSignerRefusal refusal)
        : base("Host observation signing refused: " + refusal) { Refusal = refusal; }
}

// Signs guest registration observations with the existing fixed machine key, and nothing else.
// No product code constructs it. It cannot create, change, delete or privately export a key.
// Every call opens the key again and checks the handle that then signs.
internal sealed class HostObservationSigner : IGuestRegistrationObservationSigner
{
    private const int Silent = 0x40, Machine = 0x20, OwnerGroupDacl = 1 | 2 | 4;
    private const uint HardwareImplementation = 1, SoftwareImplementation = 2, SignOnly = 2, Tpm20 = 2;
    private const int MaximumProperty = 1024, PublicBlobLength = 72, SignatureLength = 64;
    private const string PublicBlob = "ECCPUBLICBLOB";

    private readonly string fingerprint;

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
        public StorageHandle() : base(true) { }
        protected override bool ReleaseHandle() { return NCryptFreeObject(handle) == 0; }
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

    /// <param name="registeredFingerprint">Lowercase hex SHA-256 of the uncompressed public point
    /// that the Human confirmed at host registration. Must never come from the key itself, a
    /// guest or a response.</param>
    public HostObservationSigner(string registeredFingerprint)
    {
        Require(registeredFingerprint != null && Regex.IsMatch(registeredFingerprint, @"\A[0-9a-f]{64}\z"),
            HostSignerRefusal.Configuration);
        fingerprint = registeredFingerprint;
    }

    /// <summary>Returns 64 bytes of P1363 r || s, or throws. The CNG calls cannot be cancelled,
    /// so this does not bound its own duration.</summary>
    public byte[] Sign(GuestRegistrationObservation observation)
    {
        if (observation == null) throw new ArgumentNullException("observation");
        SecurityIdentifier account;
        Require(ServiceIdentity.Check(out account) == StopCode.None && account != null, HostSignerRefusal.Identity);

        StorageHandle provider;
        int status = NCryptOpenStorageProvider(out provider, HyperVHostKeyInspection.ProviderName, 0);
        using (provider)
        {
            Require(status == 0 && !provider.IsInvalid, HostSignerRefusal.Provider);
            uint implementation = ReadDword(provider, "Impl Type");
            Require((implementation & (HardwareImplementation | SoftwareImplementation)) == HardwareImplementation,
                HostSignerRefusal.Provider);

            StorageHandle key;
            status = NCryptOpenKey(provider, out key, HyperVHostKeyInspection.KeyName, 0, Machine | Silent);
            using (key)
            {
                Require(status == 0 && !key.IsInvalid, HostSignerRefusal.Key);
                RequireProtected(key, account);
                byte[] publicBlob = ReadRegisteredKey(key);

                // Hashing stays here so that no method accepts a hash or other bytes to sign.
                byte[] hash, signature = new byte[SignatureLength];
                using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(observation.GetPayload());
                int written;
                status = NCryptSignHash(key, IntPtr.Zero, hash, hash.Length, signature, signature.Length, out written, Silent);
                Require(status == 0 && written == SignatureLength && Verifies(publicBlob, hash, signature),
                    HostSignerRefusal.Signature);
                return signature;
            }
        }
    }

    // These are the provider's own claims about this handle. They neither attest that the key
    // was created in this TPM nor distinguish a physical TPM from a virtual one.
    private static void RequireProtected(StorageHandle key, SecurityIdentifier account)
    {
        Require(ReadDword(key, "Key Type") == Machine && ReadDword(key, "Export Policy") == 0
            && ReadDword(key, "Key Usage") == SignOnly, HostSignerRefusal.Property);

        byte[] descriptor = ReadProperty(key, "Security Descr", OwnerGroupDacl);
        try { HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(account.Value, descriptor); }
        catch (Exception) { throw new HostSignerRefusedException(HostSignerRefusal.Access); }

        // A TPM 2.0 object name is its SHA-256 algorithm ID (0x000B) followed by the digest.
        byte[] name = ReadProperty(key, "PCP_TPM2BNAME", 0);
        Require(name.Length == 34 && name[0] == 0 && name[1] == 0x0b, HostSignerRefusal.Tpm);
        // The version belongs to the local device; no API ties it to the key handle.
        HyperVHostKeyInspection.TpmDeviceInfo device = new HyperVHostKeyInspection.TpmDeviceInfo { StructVersion = Tpm20 };
        Require(Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(HyperVHostKeyInspection.TpmDeviceInfo)), ref device) == 0
            && device.TpmVersion == Tpm20, HostSignerRefusal.Tpm);
    }

    private byte[] ReadRegisteredKey(StorageHandle key)
    {
        byte[] blob = new byte[PublicBlobLength];
        int written;
        int status = NCryptExportKey(key, IntPtr.Zero, PublicBlob, IntPtr.Zero, blob, blob.Length, out written, Silent);
        Require(status == 0 && written == blob.Length, HostSignerRefusal.PublicKey);
        string actual;
        try { actual = HyperVHostKeyInspection.FingerprintFromBlob(blob); }
        catch (ArgumentException) { throw new HostSignerRefusedException(HostSignerRefusal.PublicKey); }
        Require(string.Equals(actual, fingerprint, StringComparison.Ordinal), HostSignerRefusal.PublicKey);
        return blob;
    }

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
