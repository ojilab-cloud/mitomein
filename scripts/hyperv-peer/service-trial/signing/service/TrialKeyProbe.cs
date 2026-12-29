using System;
using System.Runtime.InteropServices;

internal enum KeyIdentity { Unknown, NotOpened, Different, Same }

// Tells which key has the fixed name, before anything else about it is judged. PlatformHostKey
// compares the fingerprint last, so its refusals alone do not say whether it was the right key.
// It can neither sign nor change a key. PlatformHostKey still repeats every check for itself.
internal static class TrialKeyProbe
{
    private const int Machine = 0x20, Silent = 0x40, BlobLength = 72;

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenKey(IntPtr provider, out IntPtr key, string name, int legacy, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptExportKey(IntPtr key, IntPtr exportKey, string type, IntPtr parameters, [Out] byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFreeObject(IntPtr handle);

    // Every answer but Unknown promises that both handles were released without an error.
    public static KeyIdentity Read(string fingerprint)
    {
        IntPtr provider;
        int status = NCryptOpenStorageProvider(out provider, HyperVHostKeyInspection.ProviderName, 0);
        if (provider == IntPtr.Zero) return status != 0 ? KeyIdentity.NotOpened : KeyIdentity.Unknown;
        KeyIdentity identity = KeyIdentity.Unknown;
        bool released = false;
        try { if (status == 0) identity = ReadKey(provider, fingerprint); }
        finally { released = NCryptFreeObject(provider) == 0; }
        return released ? identity : KeyIdentity.Unknown;
    }

    private static KeyIdentity ReadKey(IntPtr provider, string fingerprint)
    {
        IntPtr key;
        int status = NCryptOpenKey(provider, out key, HyperVHostKeyInspection.KeyName, 0, Machine | Silent);
        if (key == IntPtr.Zero) return status != 0 ? KeyIdentity.NotOpened : KeyIdentity.Unknown;
        KeyIdentity identity = KeyIdentity.Unknown;
        bool released = false;
        try
        {
            byte[] blob = new byte[BlobLength];
            int written;
            if (status == 0 && NCryptExportKey(key, IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, blob.Length, out written, Silent) == 0
                && written == blob.Length)
                identity = string.Equals(HyperVHostKeyInspection.FingerprintFromBlob(blob), fingerprint, StringComparison.Ordinal)
                    ? KeyIdentity.Same : KeyIdentity.Different;
        }
        catch (ArgumentException) { } // Not a P-256 public blob: whose key it is stays unknown.
        finally { released = NCryptFreeObject(key) == 0; }
        return released ? identity : KeyIdentity.Unknown;
    }
}
