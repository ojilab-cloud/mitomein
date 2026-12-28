using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// One manually supervised exchange with one VM, then exit. Trial only: the key, origin and
// parent registration are throwaway values that no Broker knows. Never part of the service.
// Output: one JSON line once it is listening, then one fixed verdict line. Nothing else.
internal sealed class HostTrial
{
    private const int Port = 50101, ConnectionSeconds = 30, ChallengeSeconds = 240;
    private const string Origin = "https://broker.invalid", HostRegistrationId = "trial-host-v1";
    private const uint Abandoned = 3;
    private static readonly TimeSpan TotalLimit = TimeSpan.FromSeconds(240);
    private static readonly TimeSpan ProviderLimit = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopLimit = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan SigningLimit = TimeSpan.FromSeconds(15);

    private readonly Guid expectedVm;
    // Names the step that is running, so that any failure leaves a fixed text behind.
    // Read by the main thread only after the lifecycle has seen the worker end.
    private string verdict = "trial-stopped-at-provider";

    private HostTrial(Guid expectedVm) { this.expectedVm = expectedVm; }

    [DllImport("kernel32.dll", ExactSpelling = true)] private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", ExactSpelling = true)] private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    public static int Main(string[] args)
    {
        return Run(args, TotalLimit, SigningLimit, delegate { TerminateProcess(GetCurrentProcess(), Abandoned); });
    }

    /// <param name="terminate">Must not return in the product of this file: a blocked native call
    /// cannot be cancelled, and only the end of the process releases what it holds.</param>
    internal static int Run(string[] args, TimeSpan totalLimit, TimeSpan signingLimit, Action terminate)
    {
        Guid vm;
        if (args.Length != 1 || !Guid.TryParseExact(args[0], "D", out vm) || vm == Guid.Empty
            || !string.Equals(vm.ToString("D"), args[0], StringComparison.Ordinal))
            return Finish("trial-arguments-refused", 2);

        HostTrial trial = new HostTrial(vm);
        bool abandoned = false;
        try
        {
            ServiceLifecycle lifecycle = null;
            // The service's own supervision, without SCM: no state is reported anywhere, and the
            // dedicated-account check does not apply to a process started by an operator.
            lifecycle = new ServiceLifecycle(delegate { return true; }, delegate { return StopCode.None; },
                ProviderReachability.Check,
                delegate(CancellationToken stop, ServiceLifecycle.SigningWindow window)
                {
                    try { trial.Observe(stop, window); }
                    finally { lifecycle.RequestStop(); }
                    return StopCode.None;
                },
                delegate { abandoned = true; Finish("trial-abandoned", 0); terminate(); },
                ProviderLimit, StopLimit, signingLimit);
            using (new Timer(delegate { lifecycle.RequestStop(); }, null, totalLimit, Timeout.InfiniteTimeSpan))
                lifecycle.Run();
        }
        catch (Exception) { if (!abandoned) return Finish("trial-failed", 1); }
        if (abandoned) return (int)Abandoned;
        if (EphemeralKey.ReleaseFailed) return Finish("trial-release-failed", 1);
        return Finish(trial.verdict, trial.verdict == "trial-Answered" ? 0 : 1);
    }

    private static int Finish(string text, int code)
    {
        try { Console.WriteLine(text); }
        catch (Exception) { return 1; }
        return code;
    }

    private void Observe(CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        // Stops before any key exists if the operator's rights cannot see the VM. The lookup that
        // counts is the one after accept.
        verdict = "trial-stopped-at-inventory";
        RunningVmInventory.RequireRunning(expectedVm);
        verdict = "trial-stopped-at-key";
        using (EphemeralKey key = new EphemeralKey())
        {
            HyperVRegistrationPeer peer;
            GuestRegistrationApproval approval;
            verdict = "trial-stopped-at-listener";
            // Closed after the first peer, before its request is read.
            using (HyperVRegistrationListener listener = new HyperVRegistrationListener(Port, ConnectionSeconds))
            {
                verdict = "trial-stopped-at-ready";
                approval = Announce(key.PublicPoint);
                verdict = "trial-stopped-at-accept";
                peer = listener.Accept(stop);
            }
            verdict = "trial-stopped-at-exchange";
            GuestRegistrationResult result = GuestRegistrationExchange.Answer(peer, approval,
                delegate(Guid id) { return new HyperVInventoryEntry(RunningVmInventory.RequireRunning(id), "Running"); },
                UnixSeconds, new Signer(key, window));
            // Enum names only.
            verdict = "trial-" + result.Outcome + (result.Refusal.HasValue ? "-" + result.Refusal.Value : "");
        }
    }

    // The operator's start of this process for one VM stands in for the Human's approval.
    private GuestRegistrationApproval Announce(byte[] publicPoint)
    {
        byte[] random = new byte[32];
        using (RandomNumberGenerator generator = RandomNumberGenerator.Create()) generator.GetBytes(random);
        string challenge = Encode(random);
        long issuedAt = UnixSeconds(), expiresAt = issuedAt + ChallengeSeconds;
        GuestRegistrationApproval approval = new GuestRegistrationApproval(
            new GuestRegistrationTrust(Origin, HostRegistrationId), expectedVm, challenge, issuedAt, expiresAt);
        Console.WriteLine("{\"challenge\":\"" + challenge + "\",\"issuedAt\":" + issuedAt.ToString(CultureInfo.InvariantCulture)
            + ",\"expiresAt\":" + expiresAt.ToString(CultureInfo.InvariantCulture) + ",\"publicPoint\":\"" + Encode(publicPoint) + "\"}");
        return approval;
    }

    private static long UnixSeconds()
    {
        return (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).Ticks / TimeSpan.TicksPerSecond;
    }

    private static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private sealed class Signer : IGuestRegistrationObservationSigner
    {
        private readonly EphemeralKey key;
        private readonly ServiceLifecycle.SigningWindow window;
        public Signer(EphemeralKey key, ServiceLifecycle.SigningWindow window)
        {
            this.key = key;
            this.window = window;
        }
        public byte[] Sign(GuestRegistrationObservation observation)
        {
            return window.Run(delegate { return key.SignOnce(observation); });
        }
    }

    // An unnamed key exists only while its handle is open: there is no name to find, reuse or
    // delete, and the end of the process removes it even if nothing here runs.
    private sealed class EphemeralKey : IDisposable
    {
        private const int Silent = 0x40;
        private const string Dll = "ncrypt.dll";
        public static volatile bool ReleaseFailed;

        public byte[] PublicPoint { get; private set; }
        private Handle provider, key;
        private int used;

        [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NCryptOpenStorageProvider(out Handle provider, string name, int flags);
        [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NCryptCreatePersistedKey(Handle provider, out Handle key, string algorithm, string name, int legacy, int flags);
        [DllImport(Dll, ExactSpelling = true)]
        private static extern int NCryptFinalizeKey(Handle key, int flags);
        [DllImport(Dll, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int NCryptExportKey(Handle key, IntPtr exportKey, string type, IntPtr parameters, [Out] byte[] output, int length, out int written, int flags);
        [DllImport(Dll, ExactSpelling = true)]
        private static extern int NCryptSignHash(Handle key, IntPtr padding, byte[] hash, int hashLength, [Out] byte[] signature, int length, out int written, int flags);
        [DllImport(Dll, ExactSpelling = true)]
        private static extern int NCryptFreeObject(IntPtr handle);

        private sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid
        {
            public Handle() : base(true) { }
            protected override bool ReleaseHandle()
            {
                bool released = NCryptFreeObject(handle) == 0;
                if (!released) ReleaseFailed = true;
                return released;
            }
        }

        public EphemeralKey()
        {
            try
            {
                Require(NCryptOpenStorageProvider(out provider, "Microsoft Platform Crypto Provider", 0) == 0);
                Require(NCryptCreatePersistedKey(provider, out key, "ECDSA_P256", null, 0, Silent) == 0);
                Require(NCryptFinalizeKey(key, Silent) == 0);
                byte[] blob = new byte[72];
                int written;
                Require(NCryptExportKey(key, IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, blob.Length, out written, Silent) == 0
                    && written == blob.Length && BitConverter.ToUInt32(blob, 0) == 0x31534345 && BitConverter.ToUInt32(blob, 4) == 32);
                PublicPoint = new byte[65];
                PublicPoint[0] = 4;
                Buffer.BlockCopy(blob, 8, PublicPoint, 1, 64);
            }
            catch { Dispose(); throw; }
        }

        public byte[] SignOnce(GuestRegistrationObservation observation)
        {
            Require(Interlocked.Exchange(ref used, 1) == 0);
            byte[] hash, signature = new byte[64];
            using (SHA256 sha = SHA256.Create()) hash = sha.ComputeHash(observation.GetPayload());
            int written;
            Require(NCryptSignHash(key, IntPtr.Zero, hash, hash.Length, signature, signature.Length, out written, Silent) == 0
                && written == signature.Length);
            return signature;
        }

        public void Dispose()
        {
            if (key != null) key.Dispose();
            if (provider != null) provider.Dispose();
        }

        private static void Require(bool condition)
        {
            if (!condition) throw new InvalidOperationException();
        }
    }
}
