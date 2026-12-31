using System;
using System.ComponentModel;
using System.Threading;

// The host key failed. Carries nothing: neither key, token nor payload values.
internal sealed class RuntimeSignerException : Exception
{
    public RuntimeSignerException() : base("Runtime evidence signing refused.") { }
}

/// <summary>Answers use-time requests of the one registered VM until the service stops, one
/// connection at a time. A refused request is closed without a reason and does not end it.</summary>
internal sealed class UseRequestWorker
{
    private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private readonly GuestRuntimeRegistration registration;
    private readonly LogonGeneration logons;
    private readonly Func<ServiceLifecycle.SigningWindow, GuestRuntimeBinding, Func<long>, byte[]> sign;

    /// <param name="registration">Entered by the administrator, never taken from a guest.</param>
    /// <param name="logons">Closed when the work ends.</param>
    /// <param name="sign">Must do all its work inside the window it receives and call RequireCurrent
    /// immediately before the signature.</param>
    public UseRequestWorker(GuestRuntimeRegistration registration, LogonGeneration logons,
        Func<ServiceLifecycle.SigningWindow, GuestRuntimeBinding, Func<long>, byte[]> sign)
    {
        if (registration == null) throw new ArgumentNullException("registration");
        if (logons == null) throw new ArgumentNullException("logons");
        if (sign == null) throw new ArgumentNullException("sign");
        this.registration = registration;
        this.logons = logons;
        this.sign = sign;
    }

    public uint Run(CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        try
        {
            using (UseRequestListener listener = new UseRequestListener(registration.VmId, stop))
                while (true)
                    using (UseRequestConnection connection = listener.Accept()) Answer(connection, window);
        }
        catch (OperationCanceledException) { return StopCode.None; }
        catch (Win32Exception) { return UseStopCode.ListenerUnavailable; }
        catch (RuntimeSignerException) { return UseStopCode.SignerFailed; }
        finally { logons.Close(); }
    }

    /// <summary>Returns why nothing was sent, or null after the evidence was written.</summary>
    /// <exception cref="RuntimeSignerException">The host key failed, which no guest can cause.</exception>
    internal GuestRuntimeRefusal? Answer(UseRequestConnection connection, ServiceLifecycle.SigningWindow window)
    {
        try
        {
            GuestRuntimeBinding binding = GuestRuntimeBinding.Create(registration, logons.Read, connection, UnixSeconds);
            binding.Answer(Sign(window, binding), UnixSeconds);
            return null;
        }
        catch (GuestRuntimeRefusedException refused) { return refused.Refusal; }
    }

    private byte[] Sign(ServiceLifecycle.SigningWindow window, GuestRuntimeBinding binding)
    {
        try { return sign(window, binding, UnixSeconds); }
        catch (GuestRuntimeRefusedException) { throw; } // No longer current, found just before signing.
        catch (Exception) { throw new RuntimeSignerException(); }
    }

    internal static long UnixSeconds() { return (DateTime.UtcNow - Epoch).Ticks / TimeSpan.TicksPerSecond; }
}
