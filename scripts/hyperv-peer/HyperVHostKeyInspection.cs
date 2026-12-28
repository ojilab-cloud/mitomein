using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

// This reader cannot create, modify, delete, or sign with a key.
public static class HyperVHostKeyInspection
{
    public const string ProviderName = "Microsoft Platform Crypto Provider";
    public const string KeyName = "Mitomein.HyperV.HostEvidence.v1";
    private const int Silent = 0x40;
    private const int Machine = 0x20;

    public sealed class PropertyObservation
    {
        public string Status { get; private set; }
        public string Base64 { get; private set; }
        internal PropertyObservation(int status, byte[] value)
        {
            Status = "0x" + unchecked((uint)status).ToString("x8");
            Base64 = value == null ? null : Convert.ToBase64String(value);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint ReservedInterfaceType;
        public uint ReservedImplementationRevision;
    }

    public sealed class Inspection
    {
        public string Provider { get { return ProviderName; } }
        public string Name { get { return KeyName; } }
        public string ServiceSid { get; internal set; }
        public string PublicPointBase64 { get; internal set; }
        public string PublicPointSha256 { get; internal set; }
        public uint ProviderImplementationFlags { get; internal set; }
        public uint KeyTypeFlags { get; internal set; }
        public uint ExportPolicyFlags { get; internal set; }
        public uint KeyUsageFlags { get; internal set; }
        public string OwnerAndDaclSddl { get; internal set; }
        public PropertyObservation PcpTpm2Name { get; internal set; }
        public string LocalTpmDeviceStatus { get; internal set; }
        public TpmDeviceInfo? LocalTpmDevice { get; internal set; }
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptOpenKey(IntPtr provider, out IntPtr key, string name, int legacy, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptGetProperty(IntPtr handle, string name, byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    private static extern int NCryptExportKey(IntPtr key, IntPtr exportKey, string type, IntPtr parameters, byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll")]
    private static extern int NCryptFreeObject(IntPtr handle);
    [DllImport("tbs.dll")]
    private static extern uint Tbsi_GetDeviceInfo(uint size, ref TpmDeviceInfo info);

    private static void Check(int status)
    {
        if (status != 0) throw new Win32Exception(status, "CNG inspection failed; no fallback or UI is permitted.");
    }

    private static byte[] GetProperty(IntPtr handle, string name, int flags, out int status)
    {
        int length;
        status = NCryptGetProperty(handle, name, null, 0, out length, flags | Silent);
        if (status != 0) return null;
        if (length <= 0 || length > 65536) throw new InvalidOperationException("Invalid property length.");
        byte[] value = new byte[length];
        int written;
        status = NCryptGetProperty(handle, name, value, value.Length, out written, flags | Silent);
        if (status != 0) return null;
        if (written != length) throw new InvalidOperationException("Property size changed during inspection.");
        return value;
    }

    private static uint GetDword(IntPtr handle, string name)
    {
        int status;
        byte[] value = GetProperty(handle, name, 0, out status);
        Check(status);
        if (value.Length != 4) throw new InvalidOperationException("Expected a DWORD property.");
        return BitConverter.ToUInt32(value, 0);
    }

    // Public representation only. This does not validate a curve point or prove key possession.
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

    // The future service must call this in its own enabled service-SID context.
    // No arbitrary key name, provider, current-user scope, or external handle is accepted.
    public static Inspection InspectDedicatedMachineKey(string expectedServiceSid)
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8)
            throw new PlatformNotSupportedException("Use a 64-bit Windows service context.");
        SecurityIdentifier sid = new SecurityIdentifier(expectedServiceSid);
        if (!System.Text.RegularExpressions.Regex.IsMatch(sid.Value, @"\AS-1-5-80(?:-[0-9]+){5}\z"))
            throw new ArgumentException("Expected a dedicated Windows service SID.");
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(identity).IsInRole(sid))
                throw new UnauthorizedAccessException("The expected service SID must be enabled in the caller token.");
        }
        IntPtr provider = IntPtr.Zero;
        IntPtr key = IntPtr.Zero;
        try
        {
            Check(NCryptOpenStorageProvider(out provider, ProviderName, 0));
            Check(NCryptOpenKey(provider, out key, KeyName, 0, Machine | Silent));
            uint implementation = GetDword(provider, "Impl Type");
            uint keyType = GetDword(key, "Key Type");
            if ((keyType & Machine) == 0) throw new InvalidOperationException("Expected a machine-scope key.");
            uint export = GetDword(key, "Export Policy");
            uint usage = GetDword(key, "Key Usage");
            int status;
            byte[] descriptor = GetProperty(key, "Security Descr", 1 | 4, out status);
            Check(status);
            string sddl = new RawSecurityDescriptor(descriptor, 0).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
            byte[] name = GetProperty(key, "PCP_TPM2BNAME", 0, out status);
            PropertyObservation tpmName = new PropertyObservation(status, name);
            byte[] blob = new byte[72];
            int written;
            Check(NCryptExportKey(key, IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, blob.Length, out written, Silent));
            if (written != blob.Length) throw new InvalidOperationException("Invalid public blob length.");
            TpmDeviceInfo device = new TpmDeviceInfo { StructVersion = 2 };
            uint deviceStatus = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(TpmDeviceInfo)), ref device);
            return new Inspection {
                ServiceSid = sid.Value, PublicPointBase64 = Convert.ToBase64String(PublicPointFromBlob(blob)),
                PublicPointSha256 = FingerprintFromBlob(blob), ProviderImplementationFlags = implementation,
                KeyTypeFlags = keyType, ExportPolicyFlags = export, KeyUsageFlags = usage,
                OwnerAndDaclSddl = sddl, PcpTpm2Name = tpmName,
                LocalTpmDeviceStatus = "0x" + deviceStatus.ToString("x8"),
                LocalTpmDevice = deviceStatus == 0 ? (TpmDeviceInfo?)device : null
            };
        }
        finally
        {
            if (key != IntPtr.Zero) NCryptFreeObject(key);
            if (provider != IntPtr.Zero) NCryptFreeObject(provider);
        }
    }
}
