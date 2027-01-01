using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// The directory of the executable is otherwise searched first, for every call of this assembly.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// The entry of the trial service, chosen when it is built. ServiceHost.cs is compiled unchanged for
// its dispatcher; its own entry, which never uses a key, is not reached in this program.
internal static class TrialServiceHost
{
    private const int NotStarted = 2;
    // The limits of ServiceHost, which the flow of the trial waits for.
    private static readonly TimeSpan ProviderLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan SigningLimit = TimeSpan.FromSeconds(30);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    public static int Main()
    {
        if (Environment.OSVersion.Platform != PlatformID.Win32NT || IntPtr.Size != 8) return NotStarted;
        return ServiceHost.Dispatch(CheckAccount, TrialKeyWorker.Serve, Abandon, ProviderLimit, StopLimit, SigningLimit)
            ? 0 : NotStarted;
    }

    private static uint CheckAccount()
    {
        SecurityIdentifier account;
        return TrialKeyWorker.CheckAccount(out account);
    }

    private static void Abandon() { TerminateProcess(GetCurrentProcess(), StopCode.Abandoned); }
}
