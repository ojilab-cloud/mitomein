using System;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

// Unconnected prototype. This file opens no key, service, socket or file and cannot sign.
internal enum HostRegistrationRefusal { Configuration, Challenge, Clock, Protection, PublicKey }

// Carries only the refused boundary, never challenge, key or SID values.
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
        return new HostRegistrationChallenge { Value = match.Groups[1].Value, IssuedAt = issuedAt, ExpiresAt = expiresAt };
    }
}

// Raw values that the host itself read from one open handle of the fixed key, its provider and
// the local TPM device. A value that could not be read stays null and is refused. There is
// deliberately no "verified" flag to set.
internal sealed class HostKeyReadings
{
    public string ProviderName { get; set; }
    public uint? ProviderImplementation { get; set; }
    public uint? TpmVersion { get; set; }
    public byte[] PcpTpm2Name { get; set; }
    public uint? KeyType { get; set; }
    public uint? ExportPolicy { get; set; }
    public uint? KeyUsage { get; set; }
    public byte[] OwnerGroupDacl { get; set; }
    public byte[] PublicBlob { get; set; }
}

// A public point whose local protection report was derived from readings that all passed.
// These remain claims of the trusted Windows host, not a TPM attestation.
internal sealed class HostKeyProtection
{
    private const uint Hardware = 1, Software = 2, Machine = 0x20, SignOnly = 2, Tpm20 = 2;

    // Lowercase hex SHA-256 of the uncompressed point, for the Human to compare on this host.
    public string Fingerprint { get; private set; }
    internal string EncodedPoint { get; private set; }
    internal string Report { get; private set; }
    private HostKeyProtection() { }

    /// <param name="serviceAccount">SID that ServiceIdentity confirmed for this process.
    /// Must not be taken from the key's own descriptor.</param>
    public static HostKeyProtection Verify(HostKeyReadings readings, SecurityIdentifier serviceAccount)
    {
        if (readings == null) throw new ArgumentNullException("readings");
        if (serviceAccount == null) throw new ArgumentNullException("serviceAccount");

        bool provider = string.Equals(readings.ProviderName, HyperVHostKeyInspection.ProviderName, StringComparison.Ordinal);
        bool hardware = (readings.ProviderImplementation & (Hardware | Software)) == Hardware;
        bool tpm20 = readings.TpmVersion == Tpm20;
        // A TPM 2.0 object name is its SHA-256 algorithm ID (0x000B) followed by the digest.
        byte[] name = readings.PcpTpm2Name;
        bool named = name != null && name.Length == 34 && name[0] == 0 && name[1] == 0x0b;
        bool machine = readings.KeyType == Machine;
        bool unexportable = readings.ExportPolicy == 0;
        bool signOnly = readings.KeyUsage == SignOnly;
        bool restricted = IsRestricted(readings.OwnerGroupDacl, serviceAccount);
        HostRegistrationRefusedException.Require(provider && hardware && tpm20 && named && machine && unexportable
            && signOnly && restricted, HostRegistrationRefusal.Protection);

        try
        {
            return new HostKeyProtection
            {
                Fingerprint = HyperVHostKeyInspection.FingerprintFromBlob(readings.PublicBlob),
                EncodedPoint = Convert.ToBase64String(HyperVHostKeyInspection.PublicPointFromBlob(readings.PublicBlob))
                    .TrimEnd('=').Replace('+', '-').Replace('/', '_'),
                Report = "[\"windows-pcp-tpm2-v1\",\"" + readings.ProviderName + "\"," + Json(hardware) + ","
                    + Json(readings.TpmVersion.Value) + "," + Json(named) + "," + Json(machine) + ","
                    + Json(readings.ExportPolicy.Value) + "," + Json(readings.KeyUsage.Value) + "," + Json(restricted) + "]"
            };
        }
        catch (ArgumentException) { throw new HostRegistrationRefusedException(HostRegistrationRefusal.PublicKey); }
    }

    private static bool IsRestricted(byte[] descriptor, SecurityIdentifier account)
    {
        try { HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(account.Value, descriptor); return true; }
        catch (Exception) { return false; }
    }

    private static string Json(bool value) { return value ? "true" : "false"; }
    private static string Json(uint value) { return value.ToString(CultureInfo.InvariantCulture); }
}

// The only payload a host registration signer may accept. It cannot be built from
// caller-supplied bytes and is unrelated to GuestRegistrationObservation.
internal sealed class HostRegistrationPayload
{
    private const string Domain = "mitomein-hyperv-host-registration-v1";
    private readonly byte[] payload;

    // The key that must sign, and the instant from which the signature must not be released.
    public string Fingerprint { get; private set; }
    public long ExpiresAt { get; private set; }

    private HostRegistrationPayload(byte[] bytes) { payload = bytes; }

    /// <summary>Returns a copy so that holders cannot alter the checked bytes.</summary>
    public byte[] GetPayload() { return (byte[])payload.Clone(); }

    /// <param name="unixSeconds">Host clock, read here because the key is examined after the challenge arrives.</param>
    public static HostRegistrationPayload Create(HostRegistrationTrust trust, string challengeText,
        HostKeyProtection key, Func<long> unixSeconds)
    {
        if (key == null) throw new ArgumentNullException("key");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        HostRegistrationChallenge challenge = HostRegistrationChallenge.Parse(trust, challengeText);
        long now = unixSeconds();
        HostRegistrationRefusedException.Require(now >= challenge.IssuedAt && now < challenge.ExpiresAt, HostRegistrationRefusal.Clock);
        // Every string below is already restricted to characters that JSON does not escape.
        return new HostRegistrationPayload(Encoding.ASCII.GetBytes("[\"" + Domain + "\",\"" + trust.BrokerOrigin + "\",\""
            + challenge.Value + "\"," + challenge.IssuedAt.ToString(CultureInfo.InvariantCulture) + ","
            + challenge.ExpiresAt.ToString(CultureInfo.InvariantCulture) + ",\"" + key.EncodedPoint + "\"," + key.Report + "]"))
        { Fingerprint = key.Fingerprint, ExpiresAt = challenge.ExpiresAt };
    }
}
