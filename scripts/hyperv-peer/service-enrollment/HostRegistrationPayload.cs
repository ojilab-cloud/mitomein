using System;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

// Unconnected prototype. This file opens no key, service, socket or file and cannot sign.
internal enum HostRegistrationRefusal { Configuration, Challenge, Clock }

// Carries only the refused boundary, never challenge values.
internal sealed class HostRegistrationRefusedException : Exception
{
    public HostRegistrationRefusal Refusal { get; private set; }
    public HostRegistrationRefusedException(HostRegistrationRefusal refusal)
        : base("Host registration refused: " + refusal) { Refusal = refusal; }

    internal static void Require(bool condition, HostRegistrationRefusal refusal)
    {
        if (!condition) throw new HostRegistrationRefusedException(refusal);
    }
}

// The Broker origin fixed by the Human at service configuration time, never by a challenge.
internal sealed class HostRegistrationTrust
{
    public string BrokerOrigin { get; private set; }
    public HostRegistrationTrust(string brokerOrigin)
    {
        HostRegistrationRefusedException.Require(GuestRegistrationTrust.IsCanonicalOrigin(brokerOrigin),
            HostRegistrationRefusal.Configuration);
        BrokerOrigin = brokerOrigin;
    }
}

// The short-lived challenge that the Human carries from Console by hand.
internal sealed class HostRegistrationChallenge
{
    private const long MaximumSafeInteger = 9007199254740991;
    // Accepts only the text Console displays. The last character of 32 encoded bytes
    // has two unused bits, so the listed characters are the canonical ones.
    private static readonly Regex Text = new Regex(
        @"\A\{""challenge"":""([A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])"",""brokerOrigin"":""([!#-\[\]-~]{1,300})"","
            + @"""issuedAt"":(0|[1-9][0-9]{0,15}),""expiresAt"":([1-9][0-9]{0,15})\}\z", RegexOptions.CultureInvariant);

    public string BrokerOrigin { get; private set; }
    public string Value { get; private set; }
    public long IssuedAt { get; private set; }
    public long ExpiresAt { get; private set; }
    private HostRegistrationChallenge() { }

    public static HostRegistrationChallenge Parse(HostRegistrationTrust trust, string text)
    {
        if (trust == null) throw new ArgumentNullException("trust");
        Match match = Text.Match(text ?? "");
        HostRegistrationRefusedException.Require(match.Success
            && string.Equals(match.Groups[2].Value, trust.BrokerOrigin, StringComparison.Ordinal), HostRegistrationRefusal.Challenge);
        long issuedAt = long.Parse(match.Groups[3].Value, CultureInfo.InvariantCulture);
        long expiresAt = long.Parse(match.Groups[4].Value, CultureInfo.InvariantCulture);
        HostRegistrationRefusedException.Require(expiresAt <= MaximumSafeInteger && expiresAt > issuedAt
            && expiresAt - issuedAt <= 300, HostRegistrationRefusal.Challenge);
        return new HostRegistrationChallenge
        {
            BrokerOrigin = trust.BrokerOrigin, Value = match.Groups[1].Value, IssuedAt = issuedAt, ExpiresAt = expiresAt
        };
    }

    public void RequireCurrent(long now)
    {
        HostRegistrationRefusedException.Require(now >= IssuedAt && now < ExpiresAt, HostRegistrationRefusal.Clock);
    }
}

// The only payload a host registration signer may accept. It cannot be built from
// caller-supplied bytes and is unrelated to GuestRegistrationObservation.
internal sealed class HostRegistrationPayload
{
    private const string Domain = "mitomein-hyperv-host-registration-v1";
    private readonly byte[] payload;

    private HostRegistrationPayload(byte[] bytes) { payload = bytes; }

    /// <summary>Returns a copy so that holders cannot alter the checked bytes.</summary>
    public byte[] GetPayload() { return (byte[])payload.Clone(); }

    /// <param name="key">The open key that will sign; it supplies its own point and report.</param>
    /// <param name="unixSeconds">Host clock, read here because the key is examined after the challenge arrives.</param>
    public static HostRegistrationPayload Create(HostRegistrationChallenge challenge, PlatformHostKey key, Func<long> unixSeconds)
    {
        if (challenge == null) throw new ArgumentNullException("challenge");
        if (key == null) throw new ArgumentNullException("key");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        challenge.RequireCurrent(unixSeconds());
        // Every string below is already restricted to characters that JSON does not escape.
        return new HostRegistrationPayload(Encoding.ASCII.GetBytes("[\"" + Domain + "\",\"" + challenge.BrokerOrigin + "\",\""
            + challenge.Value + "\"," + challenge.IssuedAt.ToString(CultureInfo.InvariantCulture) + ","
            + challenge.ExpiresAt.ToString(CultureInfo.InvariantCulture) + ",\"" + key.EncodedPoint + "\"," + key.ProtectionReport + "]"));
    }
}
