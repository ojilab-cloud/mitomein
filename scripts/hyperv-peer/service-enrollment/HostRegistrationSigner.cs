using System;

// Signs one Console challenge for the first registration of this host, and nothing else.
// It is not a guest observation signer. No product code constructs it.
internal sealed class HostRegistrationSigner
{
    private readonly HostRegistrationTrust trust;
    private readonly string fingerprint;
    private readonly Func<long> unixSeconds;

    /// <param name="confirmedFingerprint">Lowercase hex SHA-256 of the uncompressed public point,
    /// confirmed by the Human independently of this call. Must never come from the key opened
    /// here, the challenge or Console.</param>
    /// <param name="unixSeconds">Host clock; read just before and after the signature.</param>
    public HostRegistrationSigner(HostRegistrationTrust trust, string confirmedFingerprint, Func<long> unixSeconds)
    {
        if (trust == null) throw new ArgumentNullException("trust");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        this.trust = trust;
        this.unixSeconds = unixSeconds;
        fingerprint = PlatformHostKey.RequireFingerprint(confirmedFingerprint);
    }

    /// <summary>Returns the packet text that the Human pastes into Console, or throws.</summary>
    /// <param name="window">Covers the whole use of the key, from the identity check to the
    /// release of its handles.</param>
    public string Sign(ServiceLifecycle.SigningWindow window, string challengeText)
    {
        HostRegistrationChallenge challenge = HostRegistrationChallenge.Parse(trust, challengeText);
        HostRegistrationPayload payload;
        byte[] signature = PlatformHostKey.Sign(window, fingerprint, challenge, unixSeconds, out payload);
        // A signature that outlived the challenge is discarded here, not left to Broker.
        challenge.RequireCurrent(unixSeconds());
        return "{\"payload\":\"" + PlatformHostKey.Encode(payload.GetPayload()) + "\",\"signature\":\""
            + PlatformHostKey.Encode(signature) + "\"}";
    }
}
