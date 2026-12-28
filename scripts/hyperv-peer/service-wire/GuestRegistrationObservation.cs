using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// Unconnected prototype. This file opens no socket, key, service or VM inventory.
public enum GuestRegistrationRefusal { Configuration, Request, Target, Approval, Clock, Inventory }

/// <summary>Carries only the refused boundary, never packet or configuration values.</summary>
public sealed class GuestRegistrationRefusedException : Exception
{
    public GuestRegistrationRefusal Refusal { get; private set; }
    public GuestRegistrationRefusedException(GuestRegistrationRefusal refusal)
        : base("Guest registration observation refused: " + refusal) { Refusal = refusal; }
}

/// <summary>Broker origin and parent registration fixed by the Human at service
/// configuration time. Must never be built from a guest request.</summary>
public sealed class GuestRegistrationTrust
{
    // DNS origins only. The last label starts with a letter because WHATWG URL
    // parsing rewrites numeric hosts, which would break Broker's exact comparison.
    private static readonly Regex Origin = new Regex(
        @"\Ahttps://(?=[^:]{1,253}(?::|\z))(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?::([1-9][0-9]{0,4}))?\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex Identifier = new Regex(@"\A[!-~]{1,256}\z", RegexOptions.CultureInvariant);

    public string BrokerOrigin { get; private set; }
    public string HostRegistrationId { get; private set; }

    public GuestRegistrationTrust(string brokerOrigin, string hostRegistrationId)
    {
        if (!IsCanonicalOrigin(brokerOrigin) || !Identifier.IsMatch(hostRegistrationId ?? ""))
            throw new GuestRegistrationRefusedException(GuestRegistrationRefusal.Configuration);
        BrokerOrigin = brokerOrigin;
        HostRegistrationId = hostRegistrationId;
    }

    // Shared with host registration, which has no parent registration ID yet.
    internal static bool IsCanonicalOrigin(string value)
    {
        Match origin = Origin.Match(value ?? "");
        if (!origin.Success || !origin.Groups[1].Success) return origin.Success;
        int port = int.Parse(origin.Groups[1].Value, CultureInfo.InvariantCulture);
        // An explicit default port is not a canonical origin.
        return port != 443 && port <= 65535;
    }
}

/// <summary>The Human's approval of one existing Broker challenge for one VM, good for at most
/// one observation. Initial guest registration only. Must never be built from a guest request
/// or on behalf of an arbitrary local process. Held in memory only, so a restart leaves none;
/// Broker must still consume the challenge itself exactly once.</summary>
public sealed class GuestRegistrationApproval
{
    // Canonical Base64url of 32 bytes: the last character carries two unused zero bits.
    private static readonly Regex CanonicalChallenge = new Regex(
        @"\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z", RegexOptions.CultureInvariant);

    public GuestRegistrationTrust Trust { get; private set; }
    private readonly Guid vmId;
    private readonly string challenge;
    private readonly long issuedAt, expiresAt;
    private int spent;

    public GuestRegistrationApproval(GuestRegistrationTrust trust, Guid vmId, string challenge, long issuedAt, long expiresAt)
    {
        if (trust == null) throw new ArgumentNullException("trust");
        if (vmId == Guid.Empty || !CanonicalChallenge.IsMatch(challenge ?? "")
            || issuedAt < 0 || expiresAt <= issuedAt || expiresAt - issuedAt > 300)
            throw new GuestRegistrationRefusedException(GuestRegistrationRefusal.Configuration);
        Trust = trust;
        this.vmId = vmId;
        this.challenge = challenge;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
    }

    internal bool Covers(Guid acceptedVmId, string popChallenge, long popIssuedAt, long popExpiresAt)
    {
        return Volatile.Read(ref spent) == 0 && acceptedVmId == vmId
            && string.Equals(popChallenge, challenge, StringComparison.Ordinal)
            && popIssuedAt == issuedAt && popExpiresAt == expiresAt;
    }

    /// <summary>True for one caller only. Nothing makes a spent approval usable again.</summary>
    internal bool TrySpend() { return Interlocked.Exchange(ref spent, 1) == 0; }

    /// <summary>Ends an approval that may still be unused.</summary>
    public void Revoke() { TrySpend(); }
}

/// <summary>One VM as reported by the host's own Hyper-V inventory.</summary>
public sealed class HyperVInventoryEntry
{
    public Guid Id { get; private set; }
    public string State { get; private set; }
    public HyperVInventoryEntry(Guid id, string state) { Id = id; State = state; }
}

/// <summary>The only payload a registration signer may accept. It cannot be built
/// from caller-supplied bytes. It asserts the VM observed by the host and the digest
/// of the received PoP; not a valid PoP signature or a guest UID. Each one has spent its
/// own approval, so nothing can be signed without one. Sign it once.</summary>
public sealed class GuestRegistrationObservation
{
    private const string ObservationDomain = "mitomein-hyperv-guest-observation-v1";
    private const string DigestDomain = "mitomein-hyperv-guest-pop-digest-v1";
    private const long MaximumSafeInteger = 9007199254740991;
    private const int MaximumEncodedLength = 16384;

    // Accept one serialization instead of a general JSON reader: .NET Framework
    // readers tolerate syntax that Broker's JSON.parse rejects or reads differently.
    private const string Text = @"""((?:[!#-\[\]-~]|\\[""\\])*)""";
    private const string Integer = @"(0|[1-9][0-9]{0,15})";
    private static readonly Regex Possession = new Regex(
        @"\A\[""mitomein-hyperv-guest-registration-v1""," + Text + "," + Text + "," + Integer + "," + Integer + ","
            + Text + "," + Text + "," + Integer + "," + Text + "," + Text + @"\]\z", RegexOptions.CultureInvariant);
    private static readonly Regex Base64Url = new Regex(@"\A[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant);

    private readonly byte[] payload;
    private readonly long observedAt, expiresAt;
    private GuestRegistrationObservation(byte[] payload, long observedAt, long expiresAt)
    {
        this.payload = payload;
        this.observedAt = observedAt;
        this.expiresAt = expiresAt;
    }

    /// <summary>Returns a copy so that holders cannot alter the checked bytes.</summary>
    public byte[] GetPayload() { return (byte[])payload.Clone(); }

    /// <summary>Refuses once the challenge has expired or the clock has moved back.</summary>
    public void RequireCurrent(long now)
    {
        Require(now >= observedAt && now < expiresAt, GuestRegistrationRefusal.Clock);
    }

    /// <param name="approval">Spent as the last step, so a refusal before that keeps it.</param>
    /// <param name="acceptedVmId">SOCKADDR_HV.VmId from accept, never a guest claim.</param>
    /// <param name="readInventory">Fresh host inventory lookup for that VM ID.</param>
    /// <param name="unixSeconds">Host clock; read on both sides of the lookup.</param>
    public static GuestRegistrationObservation Create(GuestRegistrationApproval approval, Guid acceptedVmId,
        string popPayload, string popSignature, Func<Guid, HyperVInventoryEntry> readInventory, Func<long> unixSeconds)
    {
        if (approval == null) throw new ArgumentNullException("approval");
        if (readInventory == null) throw new ArgumentNullException("readInventory");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");

        GuestRegistrationTrust trust = approval.Trust;
        Match pop = Possession.Match(Ascii(Decode(popPayload)));
        Require(pop.Success && Decode(popSignature).Length == 3309, GuestRegistrationRefusal.Request);
        string challenge = Unescape(pop.Groups[2].Value);
        long issuedAt = ParseInteger(pop.Groups[3].Value), expiresAt = ParseInteger(pop.Groups[4].Value);
        string workload = Unescape(pop.Groups[8].Value);
        Require(Decode(challenge).Length == 32 && Decode(Unescape(pop.Groups[9].Value)).Length == 1952
            && ParseInteger(pop.Groups[7].Value) <= uint.MaxValue && workload.Length >= 1 && workload.Length <= 256
            && expiresAt > issuedAt && expiresAt - issuedAt <= 300, GuestRegistrationRefusal.Request);

        string vm = acceptedVmId.ToString("D");
        Require(acceptedVmId != Guid.Empty
            && string.Equals(Unescape(pop.Groups[1].Value), trust.BrokerOrigin, StringComparison.Ordinal)
            && string.Equals(Unescape(pop.Groups[5].Value), trust.HostRegistrationId, StringComparison.Ordinal)
            && string.Equals(Unescape(pop.Groups[6].Value), vm, StringComparison.Ordinal), GuestRegistrationRefusal.Target);
        Require(approval.Covers(acceptedVmId, challenge, issuedAt, expiresAt), GuestRegistrationRefusal.Approval);

        // Sign the time before the lookup so a slow lookup cannot overstate freshness.
        long observedAt = unixSeconds();
        Require(observedAt >= issuedAt && observedAt < expiresAt, GuestRegistrationRefusal.Clock);
        HyperVInventoryEntry current = readInventory(acceptedVmId);
        Require(current != null && current.Id == acceptedVmId
            && string.Equals(current.State, "Running", StringComparison.Ordinal), GuestRegistrationRefusal.Inventory);
        long checkedAt = unixSeconds();

        string digest = Sha256("[\"" + DigestDomain + "\",\"" + popPayload + "\",\"" + popSignature + "\"]");
        // The challenge deadline is already within 300 seconds of any accepted observation.
        GuestRegistrationObservation observation = new GuestRegistrationObservation(Encoding.ASCII.GetBytes("[\"" + ObservationDomain + "\",\""
            + trust.BrokerOrigin + "\",\"" + Escape(trust.HostRegistrationId) + "\",\"" + vm + "\",\"" + challenge
            + "\",\"" + digest + "\"," + observedAt.ToString(CultureInfo.InvariantCulture) + ","
            + expiresAt.ToString(CultureInfo.InvariantCulture) + "]"), observedAt, expiresAt);
        observation.RequireCurrent(checkedAt);
        Require(approval.TrySpend(), GuestRegistrationRefusal.Approval);
        return observation;
    }

    private static void Require(bool condition, GuestRegistrationRefusal refusal)
    {
        if (!condition) throw new GuestRegistrationRefusedException(refusal);
    }

    private static byte[] Decode(string value)
    {
        Require(value != null && value.Length <= MaximumEncodedLength && value.Length % 4 != 1
            && Base64Url.IsMatch(value), GuestRegistrationRefusal.Request);
        string padded = value.Replace('-', '+').Replace('_', '/') + new string('=', (4 - value.Length % 4) % 4);
        byte[] bytes = Convert.FromBase64String(padded);
        // Nonzero trailing bits decode successfully but are not the canonical text.
        Require(string.Equals(Convert.ToBase64String(bytes), padded, StringComparison.Ordinal), GuestRegistrationRefusal.Request);
        return bytes;
    }

    private static string Ascii(byte[] bytes)
    {
        // Encoding.ASCII would silently replace other bytes with a question mark.
        foreach (byte value in bytes) Require(value >= 0x20 && value <= 0x7e, GuestRegistrationRefusal.Request);
        return Encoding.ASCII.GetString(bytes);
    }

    private static long ParseInteger(string value)
    {
        long parsed = long.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture);
        Require(parsed <= MaximumSafeInteger, GuestRegistrationRefusal.Request);
        return parsed;
    }

    private static string Unescape(string value) { return Regex.Replace(value, @"\\(.)", "$1"); }
    private static string Escape(string value) { return value.Replace("\\", "\\\\").Replace("\"", "\\\""); }

    private static string Sha256(string value)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.ASCII.GetBytes(value))).Replace("-", "").ToLowerInvariant();
    }
}
