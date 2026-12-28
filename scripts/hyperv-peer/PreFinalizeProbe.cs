using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// One manually authorized observation, not a provisioner. No key can be opened,
// completed, used or deleted through this executable.
internal static class PreFinalizeProbe
{
    private const string Name = "Mitomein.Trial.PreSD.633cab66-6aef-4dc6-b7dc-cfea8f51428b";
    private const string Provider = "Microsoft Platform Crypto Provider";
    // Candidate SID for MitomeinHyperVHostEvidence. No SCM lookup or service is needed.
    private const string Sid = "S-1-5-80-2212889291-1644782125-3518091545-1092996091-2566468191";
    private const int Silent = 0x40, Machine = 0x20, OwnerGroupDacl = 1 | 2 | 4;
    private const string Dll = "ncrypt.dll";

    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptCreatePersistedKey(IntPtr provider, out IntPtr key, string algorithm, string name, int legacy, int flags);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptSetProperty(IntPtr handle, string property, byte[] value, int size, int flags);
    [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptGetProperty(IntPtr handle, string property, [Out] byte[] value, int size, out int written, int flags);
    [DllImport(Dll, ExactSpelling = true)]
    private static extern int NCryptFreeObject(IntPtr handle);

    private static bool Report(string stage, int status)
    {
        Console.WriteLine("{0}=0x{1:X8}", stage, status);
        return status == 0;
    }

    private static bool ReadBack(IntPtr key, byte[] expected)
    {
        const int flags = Silent | OwnerGroupDacl;
        int size, written;
        if (!Report("setSD", NCryptSetProperty(key, "Security Descr", expected, expected.Length, flags))) return false;
        if (!Report("sizeSD", NCryptGetProperty(key, "Security Descr", null, 0, out size, flags))
            || size <= 0 || size > 65536) return false;
        byte[] bytes = new byte[size];
        if (!Report("readSD", NCryptGetProperty(key, "Security Descr", bytes, size, out written, flags))
            || written != size) return false;
        HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(Sid, bytes);
        return true;
    }

    private static bool Probe(byte[] descriptor)
    {
        IntPtr provider, key;
        if (!Report("openPCP", NCryptOpenStorageProvider(out provider, Provider, 0))) return false;
        bool matched = false, released = false;
        try
        {
            int written;
            byte[] support = new byte[4];
            if (!Report("support", NCryptGetProperty(provider, "Security Descr Support", support, 4, out written, 0))
                || written != 4 || BitConverter.ToUInt32(support, 0) != 1) return false;
            Console.WriteLine("createAttempted=true");
            int status = NCryptCreatePersistedKey(provider, out key, "ECDSA_P256", Name, 0, Machine | Silent);
            if (status != 0) return Report("create", status);
            try
            {
                Report("create", status);
                matched = ReadBack(key, descriptor);
                Console.WriteLine("matched={0}", matched);
            }
            finally { released = Report("freeKey", NCryptFreeObject(key)); }
        }
        finally { released &= Report("freePCP", NCryptFreeObject(provider)); }
        return matched && released;
    }

    public static int Main(string[] args)
    {
        try
        {
            byte[] descriptor = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(Sid);
            HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(Sid, descriptor);
            if (args.Length == 0) { Console.WriteLine("descriptor-only"); return 0; }
            if (args.Length != 2 || args[0] != "--once" || args[1] != Name
                || Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return 2;
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity.IsSystem || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
            }
            Console.WriteLine("trial={0}", Name);
            return Probe(descriptor) ? 0 : 1;
        }
        catch (Exception error) { Console.WriteLine("stopped={0}", error.GetType().Name); return 1; }
    }
}
