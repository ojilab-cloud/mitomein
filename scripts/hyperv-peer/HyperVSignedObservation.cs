using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// Trial-only key pinning; neither provider provenance nor product registration.
public sealed class HyperVSignedObservation : IDisposable
{
    private IntPtr provider;
    private IntPtr key;
    private readonly byte[] publicPoint;
    public string Fingerprint { get; private set; }
    private bool signed;

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptCreatePersistedKey(IntPtr provider, out IntPtr key, string algorithm, string name, int legacy, int flags);
    [DllImport("ncrypt.dll")] private static extern int NCryptFinalizeKey(IntPtr key, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptExportKey(IntPtr key, IntPtr exportKey, string type, IntPtr parameters, byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll")]
    private static extern int NCryptSignHash(IntPtr key, IntPtr padding, byte[] hash, int hashLength, byte[] signature, int length, out int written, int flags);
    [DllImport("ncrypt.dll")] private static extern int NCryptFreeObject(IntPtr handle);

    private static void Check(int status)
    {
        if (status != 0) throw new Win32Exception(status, "CNG operation failed; no fallback or UI is permitted.");
    }

    public HyperVSignedObservation()
    {
        try
        {
            Check(NCryptOpenStorageProvider(out provider, "Microsoft Platform Crypto Provider", 0));
            // A null name creates an unnamed ephemeral key. Silent flags prohibit UI.
            Check(NCryptCreatePersistedKey(provider, out key, "ECDSA_P256", null, 0, 0x40));
            Check(NCryptFinalizeKey(key, 0x40));
            byte[] blob = new byte[72];
            int written;
            Check(NCryptExportKey(key, IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, blob.Length, out written, 0x40));
            if (written != 72 || BitConverter.ToUInt32(blob, 0) != 0x31534345 || BitConverter.ToUInt32(blob, 4) != 32)
                throw new InvalidOperationException("Expected a 72-byte ECS1 P-256 public blob.");
            publicPoint = new byte[65];
            publicPoint[0] = 4;
            Buffer.BlockCopy(blob, 8, publicPoint, 1, 64);
            using (SHA256 sha = SHA256.Create())
                Fingerprint = BitConverter.ToString(sha.ComputeHash(publicPoint)).Replace("-", "").ToLowerInvariant();
        }
        catch { Dispose(); throw; }
    }

    public string SignObservation(Guid observedVm, string challenge, long observedAt)
    {
        if (signed || key == IntPtr.Zero) throw new InvalidOperationException("Only one observation may be signed.");
        if (observedVm == Guid.Empty || observedAt < 0 || challenge == null || challenge.Length != 64)
            throw new ArgumentException("Invalid observation.");
        foreach (char value in challenge)
            if (!(value >= '0' && value <= '9') && !(value >= 'a' && value <= 'f'))
                throw new ArgumentException("Invalid challenge.");
        signed = true;
        // All non-VM identity/generation claims are deliberately synthetic, not guest input.
        string json = "[\"mitomein-hyperv-host-evidence-v1\",\"synthetic-probe-host\",\"synthetic-request-digest\",\"" + challenge
            + "\",\"" + observedVm.ToString() + "\",\"synthetic-run-generation\",\"synthetic-workload\",\"synthetic-presenter-key\","
            + observedAt.ToString(System.Globalization.CultureInfo.InvariantCulture) + ","
            + checked(observedAt + 60).ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
        byte[] payload = Encoding.UTF8.GetBytes(json);
        byte[] signature = new byte[64];
        int written;
        using (SHA256 sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(payload);
            Check(NCryptSignHash(key, IntPtr.Zero, hash, hash.Length, signature, signature.Length, out written, 0x40));
        }
        if (written != 64) throw new InvalidOperationException("Expected a 64-byte P1363 signature.");
        return "{\"publicKey\":\"" + Convert.ToBase64String(publicPoint) + "\",\"payload\":\""
            + Convert.ToBase64String(payload) + "\",\"signature\":\"" + Convert.ToBase64String(signature) + "\"}\n";
    }

    public void Dispose()
    {
        if (key != IntPtr.Zero) { NCryptFreeObject(key); key = IntPtr.Zero; }
        if (provider != IntPtr.Zero) { NCryptFreeObject(provider); provider = IntPtr.Zero; }
    }
}
