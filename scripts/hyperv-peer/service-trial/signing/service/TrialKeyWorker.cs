using System;
using System.Security.Principal;
using System.Threading;

// The work of the trial service after the provider check: at most one request, then wait for the
// stop. A failure here is no failure of the service. The manager judges the key by the reply alone
// and takes a missing one as unknown.
internal static class TrialKeyWorker
{
    public static uint Serve(CancellationToken stop, ServiceLifecycle.SigningWindow window)
    {
        Func<bool> mayContinue = delegate { return !stop.IsCancellationRequested; };
        try
        {
            using (TrialPipeClient client = TrialPipeClient.Connect())
                client.WriteReply(Answer(window, client.ReadRequest(mayContinue)), mayContinue);
        }
        catch (Exception) { }
        stop.WaitHandle.WaitOne();
        return StopCode.None;
    }

    // The account of the process, and only if the trial key is made for it. Asked by the lifecycle
    // before RUNNING, so that the manager never creates a key for another account, and again here.
    internal static uint CheckAccount(out SecurityIdentifier account)
    {
        uint result = ServiceIdentity.Check(out account);
        if (result != StopCode.None) return result;
        if (account != null && account.Value == MachineKeyTrialTarget.ServiceSid) return StopCode.None;
        account = null;
        return StopCode.NotDedicatedAccount;
    }

    // Throws if a signature came too late; the lifecycle then ends the process.
    internal static byte[] Answer(ServiceLifecycle.SigningWindow window, byte[] request)
    {
        string fingerprint, nonce;
        TrialExchange.ParseRequest(request, out fingerprint, out nonce);
        SecurityIdentifier account;
        if (CheckAccount(out account) != StopCode.None) return Without(TrialReplyStatus.Refused);

        KeyIdentity identity = KeyIdentity.Unknown;
        window.Run(delegate { identity = TrialKeyProbe.Read(fingerprint); return null; });
        if (identity == KeyIdentity.NotOpened) return Without(TrialReplyStatus.Refused);
        if (identity == KeyIdentity.Different) return Without(TrialReplyStatus.DifferentKey);
        if (identity != KeyIdentity.Same) return Without(TrialReplyStatus.Unknown);

        try
        {
            // Opens the key again and checks the account, provider, attributes, descriptor and
            // fingerprint of that handle. It returns a signature only if its handles were released.
            return TrialExchange.Reply(TrialReplyStatus.Signed, PlatformHostKey.Sign(window, fingerprint,
                GuestRegistrationObservation.ForTrial(account.Value, fingerprint, nonce)));
        }
        catch (HostSignerRefusedException refused)
        {
            // The first look was through another handle, so only the match of the refused one counts.
            // Refused lets the manager delete the key.
            if (refused.KeyMatch == HostSignerKeyMatch.Registered) return Without(TrialReplyStatus.Refused);
            return Without(refused.KeyMatch == HostSignerKeyMatch.Different ? TrialReplyStatus.DifferentKey : TrialReplyStatus.Unknown);
        }
    }

    private static byte[] Without(TrialReplyStatus status) { return TrialExchange.Reply(status, null); }
}
