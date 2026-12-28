using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Conditions that fake-cng.c presents for the published example key of RFC 6979 A.2.5.
// Shared by the signer checks and the Broker check; never evidence about a real key.
internal static class SyntheticHostKey
{
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_property(string name, byte[] value, int length, int status);

    public static readonly SecurityIdentifier Service = new SecurityIdentifier("S-1-5-80-1-2-3-4-5");

    public static void Property(string name, byte[] value, int length, int status) { fake_property(name, value, length, status); }
    public static void Property(string name, uint value) { fake_property(name, BitConverter.GetBytes(value), 4, 0); }

    public static byte[] Name(byte algorithm, int length)
    {
        byte[] name = new byte[length];
        name[1] = algorithm;
        return name;
    }

    public static void Healthy()
    {
        fake_reset();
        ServiceIdentity.Result = StopCode.None;
        ServiceIdentity.Account = Service;
        Property("Impl Type", 0x11);
        Property("Key Type", 0x20);
        Property("Export Policy", 0);
        Property("Key Usage", 2);
        byte[] descriptor = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(Service.Value);
        Property("Security Descr", descriptor, descriptor.Length, 0);
        Property("PCP_TPM2BNAME", Name(0x0b, 34), 34, 0);
    }
}
