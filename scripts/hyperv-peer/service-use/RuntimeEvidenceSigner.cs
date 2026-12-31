using System;
using System.Security.Cryptography;
using System.Security.Principal;

/// <summary>Signs GuestRuntimeBinding payloads with the registered machine key, and nothing else.
/// PlatformHostKey refuses LocalSystem by design and stays that way for registration, so the
/// use-time path opens the same key itself. Every call opens and checks the key again. No service
/// contains it while no source of a run generation is approved.</summary>
internal static class RuntimeEvidenceSigner
{
    private const int OwnerGroupDacl = 1 | 2 | 4, SignatureLength = 64;

    /// <summary>Returns 64 bytes of P1363 r || s, or throws. The run, the logon and the deadline are
    /// read again after the key was checked, immediately before the signature.</summary>
    /// <param name="fingerprint">From the administrator's settings, never from the key itself.</param>
    /// <exception cref="GuestRuntimeRefusedException">The request is no longer current.</exception>
    public static byte[] Sign(ServiceLifecycle.SigningWindow window, string fingerprint, GuestRuntimeBinding binding,
        Func<long> unixSeconds)
    {
        if (window == null) throw new ArgumentNullException("window");
        if (binding == null) throw new ArgumentNullException("binding");
        return window.Run(delegate { return OpenAndSign(fingerprint, binding, unixSeconds); });
    }

    private static byte[] OpenAndSign(string fingerprint, GuestRuntimeBinding binding, Func<long> unixSeconds)
    {
        Require(UseServiceIdentity.IsDedicatedSystemService());
        string service = new NTAccount(HyperVHostSetupPolicy.ServiceAccount).Translate(typeof(SecurityIdentifier)).Value;

        // Facts about the provider and the local TPM. No managed API reads them from the key handle.
        HyperVHostKeyInspection.Inspection seen = HyperVHostKeyInspection.InspectDedicatedMachineKey(service);
        Require((seen.ProviderImplementationFlags & 3) == 1 // Hardware, and not also software.
            && seen.LocalTpmDevice.HasValue && seen.LocalTpmDevice.Value.TpmVersion == 2);

        using (CngKey key = CngKey.Open(HyperVHostKeyInspection.KeyName, new CngProvider(HyperVHostKeyInspection.ProviderName),
            CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent))
        {
            // Everything about the key is checked on the handle that signs.
            Require(key.IsMachineKey && key.ExportPolicy == CngExportPolicies.None && key.KeyUsage == CngKeyUsages.Signing);
            HyperVHostSetupPolicy.RequireStoredKeyDescriptor(service,
                key.GetProperty("Security Descr", (CngPropertyOptions)OwnerGroupDacl).GetValue());
            // A TPM 2.0 object name is its SHA-256 algorithm ID (0x000B) followed by the digest.
            byte[] name = key.GetProperty("PCP_TPM2BNAME", CngPropertyOptions.None).GetValue();
            Require(name != null && name.Length == 34 && name[0] == 0 && name[1] == 0x0b);
            byte[] point = key.Export(CngKeyBlobFormat.EccPublicBlob);
            Require(string.Equals(HyperVHostKeyInspection.FingerprintFromBlob(point), fingerprint, StringComparison.Ordinal));

            byte[] hash, signature;
            using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(binding.GetPayload());
            using (ECDsaCng signer = new ECDsaCng(key))
            {
                binding.RequireCurrent(unixSeconds);
                signature = signer.SignHash(hash);
            }
            // Verified by the software provider with the registered public point only.
            using (CngKey publicOnly = CngKey.Import(point, CngKeyBlobFormat.EccPublicBlob))
            using (ECDsaCng verifier = new ECDsaCng(publicOnly))
                Require(signature.Length == SignatureLength && verifier.VerifyHash(hash, signature));
            return signature;
        }
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new RuntimeSignerException();
    }
}
