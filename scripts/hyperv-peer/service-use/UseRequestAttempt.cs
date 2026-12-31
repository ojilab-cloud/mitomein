using System;
using System.Security.Principal;
using System.Threading;

internal enum UseRefusal { Spent, Identity, Logon, LogonChanged }

// Carries only the refused step, never a SID, session or logon value.
internal sealed class UseRefusedException : Exception
{
    public UseRefusal Refusal { get; private set; }
    public UseRefusedException(UseRefusal refusal) : base("Use refused: " + refusal) { Refusal = refusal; }

    internal static void Require(bool condition, UseRefusal refusal)
    {
        if (!condition) throw new UseRefusedException(refusal);
    }
}

/// <summary>The single use-time request of one service run: the real connection, console logon and
/// inventory around GuestRuntimeBinding. No product code constructs it: no source of run
/// generations is known to meet the condition of GuestRuntimeBinding.Create, and
/// <see cref="HostRunObserver"/> does not either. An unknown generation refuses before anything is
/// sent to the guest.</summary>
internal sealed class UseRequestAttempt
{
    private const int AttemptSeconds = 120;
    private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly GuestRuntimeRegistration registration;
    private readonly SecurityIdentifier human;
    private readonly Func<Guid, string> readGeneration;
    private readonly Func<string> readLoginGeneration;
    private int spent;

    /// <param name="registration">Entered by the administrator, never taken from a guest.</param>
    /// <param name="human">Windows account of the registered person, entered the same way.</param>
    /// <param name="readGeneration">See <see cref="GuestRuntimeBinding.Create"/> for what it must guarantee.</param>
    /// <param name="readLoginGeneration">See the same.</param>
    public UseRequestAttempt(GuestRuntimeRegistration registration, SecurityIdentifier human, Func<Guid, string> readGeneration,
        Func<string> readLoginGeneration)
    {
        if (registration == null) throw new ArgumentNullException("registration");
        if (human == null) throw new ArgumentNullException("human");
        if (readGeneration == null) throw new ArgumentNullException("readGeneration");
        if (readLoginGeneration == null) throw new ArgumentNullException("readLoginGeneration");
        this.registration = registration;
        this.human = human;
        this.readGeneration = readGeneration;
        this.readLoginGeneration = readLoginGeneration;
    }

    /// <summary>Runs once; a refusal also spends it. The limit covers waiting and the connection. The
    /// WTS calls have no limit of their own. Returning means that the response was written.</summary>
    /// <param name="sign">Signs GetPayload with the registered host key, after RequireCurrent.</param>
    /// <exception cref="UseRefusedException">The service, its history or the console logon.</exception>
    /// <exception cref="GuestRuntimeRefusedException">The connection, generations, request, target, clock or inventory.</exception>
    public void Run(Func<GuestRuntimeBinding, byte[]> sign, CancellationToken stop)
    {
        if (sign == null) throw new ArgumentNullException("sign");
        UseRefusedException.Require(Interlocked.Exchange(ref spent, 1) == 0, UseRefusal.Spent);
        UseRefusedException.Require(IsDedicatedService(), UseRefusal.Identity);
        using (CancellationTokenSource limit = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            limit.CancelAfter(AttemptSeconds * 1000);
            WindowsLogon before = ReadLogon();
            using (UseRequestListener listener = Open(limit.Token))
            using (UseRequestConnection connection = Accept(listener))
            {
                GuestRuntimeBinding binding = GuestRuntimeBinding.Create(registration, readGeneration, readLoginGeneration,
                    connection, RunningVmInventory.RequireRunning, UnixSeconds);
                // Unlocking or locking in between is not a change of logon.
                UseRefusedException.Require(before.IsSameLogon(ReadLogon()), UseRefusal.LogonChanged);
                stop.ThrowIfCancellationRequested();
                binding.Answer(sign(binding), UnixSeconds);
            }
        }
    }

    private UseRequestListener Open(CancellationToken token)
    {
        try { return new UseRequestListener(registration.VmId, token); }
        catch (Exception) { throw new GuestRuntimeRefusedException(GuestRuntimeRefusal.Reception); }
    }

    private static UseRequestConnection Accept(UseRequestListener listener)
    {
        try { return listener.Accept(); }
        catch (Exception) { throw new GuestRuntimeRefusedException(GuestRuntimeRefusal.Reception); }
    }

    private static bool IsDedicatedService()
    {
        try { return UseServiceIdentity.IsDedicatedSystemService(); }
        catch (Exception) { return false; }
    }

    private WindowsLogon ReadLogon()
    {
        WindowsLogon logon;
        UseRefusedException.Require(ConsoleLogon.TryRead(out logon) == LogonRefusal.None && human.Equals(logon.Human), UseRefusal.Logon);
        return logon;
    }

    private static long UnixSeconds() { return (DateTime.UtcNow - Epoch).Ticks / TimeSpan.TicksPerSecond; }
}
