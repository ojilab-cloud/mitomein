using System;
using System.Runtime.InteropServices;

// Opens and closes the fixed provider. No key or signing API is declared here, so
// success says nothing about a key, its permissions or physical TPM protection.
internal static class ProviderReachability
{
    private const string ProviderName = "Microsoft Platform Crypto Provider";
    private const uint HardwareImplementation = 1, SoftwareImplementation = 2;
    private const int Silent = 0x40;

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint NCryptOpenStorageProvider(out IntPtr provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint NCryptGetProperty(IntPtr handle, string name, out uint value, int size, out int written, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptFreeObject(IntPtr handle);

    // Must run only after SCM has accepted RUNNING: opening a provider may need SCM.
    public static uint Check()
    {
        IntPtr provider;
        uint status = NCryptOpenStorageProvider(out provider, ProviderName, 0);
        if (status != 0) return status;
        uint result = StopCode.WorkerFaulted;
        uint released;
        try { result = ReadImplementation(provider); }
        finally { released = NCryptFreeObject(provider); }
        return result != StopCode.None ? result : released;
    }

    private static uint ReadImplementation(IntPtr provider)
    {
        uint implementation;
        int written;
        uint status = NCryptGetProperty(provider, "Impl Type", out implementation, sizeof(uint), out written, Silent);
        if (status != 0) return status;
        if (written != sizeof(uint)) return StopCode.ProviderPropertyInvalid;
        // The signer refuses a provider that also claims software, so listening would be pointless.
        return (implementation & (HardwareImplementation | SoftwareImplementation)) == HardwareImplementation
            ? StopCode.None : StopCode.ProviderNotHardware;
    }
}
