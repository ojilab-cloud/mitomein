using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// Unconnected prototype. This file opens no socket, key, service or VM inventory and cannot sign.
// Login: the login generation is unknown or changed. Response: anything after the signature.
internal enum GuestRuntimeRefusal { Configuration, Reception, Request, Target, Clock, Generation, Login, Inventory, Response }

// Carries only the refused boundary, never request, configuration or VM values.
internal sealed class GuestRuntimeRefusedException : Exception
{
    public GuestRuntimeRefusal Refusal { get; private set; }
    public GuestRuntimeRefusedException(GuestRuntimeRefusal refusal)
        : base("Guest runtime binding refused: " + refusal) { Refusal = refusal; }

    internal static void Require(bool condition, GuestRuntimeRefusal refusal)
    {
        if (!condition) throw new GuestRuntimeRefusedException(refusal);
    }
}

// One Broker guest registration as known to the service. Must come from a path authenticated
// to the Human, never from a guest. Broker still decides whether it is current.
internal sealed class GuestRuntimeRegistration
{
    private static readonly Regex Identifier = new Regex(@"\A[!-~]{1,256}\z", RegexOptions.CultureInvariant);
    // Canonical Base64url of 32 bytes: the last character carries two unused zero bits.
    internal static readonly Regex Base64Url32 = new Regex(
        @"\A[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]\z", RegexOptions.CultureInvariant);

    public string HostRegistrationId { get; private set; }
    public string GuestRegistrationId { get; private set; }
    public Guid VmId { get; private set; }
    public string Workload { get; private set; }
    public string PresenterKeyRef { get; private set; }

    /// <param name="presenterKeyRef">JWK thumbprint of the registered guest key.</param>
    public GuestRuntimeRegistration(string hostRegistrationId, string guestRegistrationId, Guid vmId,
        string workload, string presenterKeyRef)
    {
        GuestRuntimeRefusedException.Require(Identifier.IsMatch(hostRegistrationId ?? "")
            && Identifier.IsMatch(guestRegistrationId ?? "") && vmId != Guid.Empty && Identifier.IsMatch(workload ?? "")
            && Base64Url32.IsMatch(presenterKeyRef ?? ""), GuestRuntimeRefusal.Configuration);
        HostRegistrationId = hostRegistrationId;
        GuestRegistrationId = guestRegistrationId;
        VmId = vmId;
        Workload = workload;
        PresenterKeyRef = presenterKeyRef;
    }
}

/// <summary>The request of one connection. The deadline is not part of the body, so a guest may
/// misstate it: it can only shorten the evidence, and Broker must still enforce the signed
/// deadline and the challenge deadline itself.</summary>
internal sealed class GuestRuntimeReception
{
    internal readonly byte[] Body;
    internal readonly long RequestExpiresAt;

    /// <param name="body">The request body exactly as received. Broker compares its digest
    /// with the body it authenticated, so it must never be re-serialized.</param>
    public GuestRuntimeReception(byte[] body, long requestExpiresAt)
    {
        if (body == null) throw new ArgumentNullException("body");
        // The checks and the digest must see one snapshot of the received bytes.
        Body = (byte[])body.Clone();
        RequestExpiresAt = requestExpiresAt;
    }
}

/// <summary>One accepted connection, owned by the host and used for one request. Types cannot
/// enforce these conditions; an implementation that breaks one can bind an old request to a new run.
/// Each nonce is new, unpredictable and made during the call that sends it. Everything is sent and
/// received on the one accepted connection, within a limited time.</summary>
internal interface IGuestRuntimeConnection
{
    /// <summary>SOCKADDR_HV.VmId from accept, never a guest claim.</summary>
    Guid PeerVmId { get; }
    /// <summary>Sends a nonce and returns the one request that carries it back.</summary>
    GuestRuntimeReception Receive();
    /// <summary>Sends another nonce. Throws unless the peer returns it and then stops sending.</summary>
    void Confirm();
    /// <summary>Sends the evidence. A payload or signature of the wrong size throws instead.</summary>
    void Respond(byte[] payload, byte[] signature);
}

/// <summary>The host evidence payload for one request. It cannot be built from caller-supplied
/// payload bytes, a digest or an already received request. Given a conforming connection and
/// generation sources, it asserts that this VM sent these request bytes during this run and
/// login generation; not that the guest signature is valid.</summary>
internal sealed class GuestRuntimeBinding
{
    private const string EvidenceDomain = "mitomein-hyperv-host-evidence-v2";
    private const string RequestPurpose = "mitomein-hyperv-request-v1";
    private const int MaximumBody = 16384, MaximumLifetime = 60;
    private const long MaximumSafeInteger = 9007199254740991;

    // Accept Broker's canonical serialization only, limited to printable ASCII strings, instead
    // of a general JSON reader: .NET Framework readers tolerate duplicate names and syntax that
    // would let the checked meaning differ from the one Broker reads in the same bytes.
    private const string Text = @"""(?:[ !#-\[\]-~]|\\[""\\])+""";
    private const string Permission = @"\{""operation"":" + Text + @",""resource"":" + Text + @"\}";
    private static readonly Regex Request = new Regex(
        @"\A\{""challenge"":(?<challenge>" + Text + @"),""guest"":(?<guest>" + Text + @"),""host"":(?<host>" + Text + @"),"
            + @"""operation"":\{""approvalId"":(?:null|" + Text + @"),""context"":\{""delegatee"":(?<delegatee>" + Text + @"),"
            + @"""delegator"":\{""id"":" + Text + @",""kind"":""human""\},""recipient"":" + Text + @",""request"":" + Text + @","
            + @"""useMode"":""(?:direct|proxy)""\},""parentId"":null,""permissions"":\[(?:" + Permission + "(?:," + Permission + @")*)?\],"
            + @"""redelegates"":(?:true|false),""ttl"":(?<ttl>0|[1-9][0-9]{0,15})\},""purpose"":""" + RequestPurpose + @"""\}\z",
        RegexOptions.CultureInvariant);
    private static readonly Regex Generation = new Regex(@"\A[!-~]{1,128}\z", RegexOptions.CultureInvariant);

    private readonly byte[] payload;
    private readonly long observedAt, validUntil;
    private readonly Sources sources;
    private readonly IGuestRuntimeConnection connection;
    private int answered;

    private GuestRuntimeBinding(byte[] payload, Sources sources, IGuestRuntimeConnection connection, long observedAt, long validUntil)
    {
        this.payload = payload;
        this.sources = sources;
        this.connection = connection;
        this.observedAt = observedAt;
        this.validUntil = validUntil;
    }

    /// <summary>Returns a copy so that holders cannot alter the checked bytes.</summary>
    public byte[] GetPayload() { return (byte[])payload.Clone(); }

    /// <summary>Reads both generations again and refuses evidence of an earlier run or login, then
    /// evidence that has expired or lies in the future. A signer must call this immediately before signing.</summary>
    public void RequireCurrent(Func<long> unixSeconds)
    {
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        sources.RequireUnchanged();
        RequireUnexpired(unixSeconds());
    }

    /// <summary>Answers the request, on the connection it came from, with a signature made over
    /// GetPayload. Sends it only if the peer returns a nonce made after signing and the binding is
    /// still current then. Runs once; a refusal also spends it. A change between that check and the
    /// guest's use of the evidence is not detected.</summary>
    public void Answer(byte[] signature, Func<long> unixSeconds)
    {
        if (signature == null) throw new ArgumentNullException("signature");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");
        Require(Interlocked.Exchange(ref answered, 1) == 0, GuestRuntimeRefusal.Response);
        Respond(connection.Confirm);
        RequireCurrent(unixSeconds);
        Respond(() => connection.Respond(GetPayload(), signature));
    }

    private static void Respond(Action step)
    {
        try { step(); }
        catch (Exception) { throw new GuestRuntimeRefusedException(GuestRuntimeRefusal.Response); }
    }

    private void RequireUnexpired(long now)
    {
        Require(now >= observedAt && now < validUntil, GuestRuntimeRefusal.Clock);
    }

    /// <summary>Checks the peer, reads the generations, receives, confirms the VM is running and reads
    /// the generations again. The first nonce is made after the first reading, so a request sent to an
    /// earlier run cannot carry it. Equal values place the whole reception inside one run and login
    /// only if values never recur.</summary>
    /// <param name="readGeneration">Independent host lookup of the VM's current run generation.
    /// Every start, restore and migration must give a value never used before for this VM, visible
    /// before the new run can connect. A throw or null means unknown and refuses.
    /// Never supply a constant or the VM ID. It is kept and read again by <see cref="RequireCurrent"/>.</param>
    /// <param name="readLoginGeneration">The random generation of the registered human's console
    /// logon, held by the service. 32 bytes in canonical Base64url. A throw or null means that it is
    /// unknown or was discarded and refuses. Kept and read again in the same way.</param>
    /// <param name="connection">Just accepted, with nothing sent or received. The caller keeps it
    /// open until <see cref="Answer"/> has returned, and closes it in every case.</param>
    /// <param name="requireRunning">Fresh inventory lookup that returns the ID it found, or
    /// throws unless that VM is running normally.</param>
    /// <param name="unixSeconds">Host clock; read after reception and after the last lookup.</param>
    public static GuestRuntimeBinding Create(GuestRuntimeRegistration registration, Func<Guid, string> readGeneration,
        Func<string> readLoginGeneration, IGuestRuntimeConnection connection, Func<Guid, Guid> requireRunning, Func<long> unixSeconds)
    {
        if (registration == null) throw new ArgumentNullException("registration");
        if (readGeneration == null) throw new ArgumentNullException("readGeneration");
        if (readLoginGeneration == null) throw new ArgumentNullException("readLoginGeneration");
        if (connection == null) throw new ArgumentNullException("connection");
        if (requireRunning == null) throw new ArgumentNullException("requireRunning");
        if (unixSeconds == null) throw new ArgumentNullException("unixSeconds");

        Require(connection.PeerVmId == registration.VmId, GuestRuntimeRefusal.Target);
        // Reading only after reception would credit a request sent before a restart to the new run.
        Sources sources = new Sources(registration.VmId, readGeneration, readLoginGeneration);
        GuestRuntimeReception received = Receive(connection);
        byte[] body = received.Body;
        Require(body.Length <= MaximumBody, GuestRuntimeRefusal.Request);
        Match request = Request.Match(Ascii(body));
        Require(request.Success && long.Parse(request.Groups["ttl"].Value, CultureInfo.InvariantCulture) <= MaximumSafeInteger,
            GuestRuntimeRefusal.Request);
        string challenge = Unquote(request.Groups["challenge"].Value);
        Require(GuestRuntimeRegistration.Base64Url32.IsMatch(challenge), GuestRuntimeRefusal.Request);
        Require(Same(Unquote(request.Groups["host"].Value), registration.HostRegistrationId)
            && Same(Unquote(request.Groups["guest"].Value), registration.GuestRegistrationId)
            && Same(Unquote(request.Groups["delegatee"].Value), registration.Workload), GuestRuntimeRefusal.Target);

        // Sign the time before the lookups so that slow ones cannot overstate freshness.
        long observedAt = unixSeconds();
        Require(observedAt >= 0 && observedAt <= MaximumSafeInteger - MaximumLifetime && received.RequestExpiresAt > observedAt,
            GuestRuntimeRefusal.Clock);
        long validUntil = Math.Min(received.RequestExpiresAt, observedAt + MaximumLifetime);

        Require(IsRunning(requireRunning, registration.VmId), GuestRuntimeRefusal.Inventory);
        sources.RequireUnchanged();

        string digest;
        using (SHA256 sha = SHA256.Create())
            digest = Convert.ToBase64String(sha.ComputeHash(body)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        GuestRuntimeBinding binding = new GuestRuntimeBinding(Encoding.ASCII.GetBytes("[\"" + EvidenceDomain + "\","
            + Quote(registration.HostRegistrationId) + ",\"" + digest + "\",\"" + challenge + "\",\"" + registration.VmId.ToString("D") + "\","
            + Quote(sources.Run) + ",\"" + sources.Login + "\"," + Quote(registration.Workload) + ",\"" + registration.PresenterKeyRef + "\","
            + observedAt.ToString(CultureInfo.InvariantCulture) + "," + validUntil.ToString(CultureInfo.InvariantCulture) + "]"),
            sources, connection, observedAt, validUntil);
        binding.RequireUnexpired(unixSeconds());
        return binding;
    }

    // The generations named in the evidence, with the lookups that must keep returning them.
    private sealed class Sources
    {
        public readonly string Run, Login;
        private readonly Guid vmId;
        private readonly Func<Guid, string> readRun;
        private readonly Func<string> readLogin;

        public Sources(Guid vmId, Func<Guid, string> readRun, Func<string> readLogin)
        {
            this.vmId = vmId;
            this.readRun = readRun;
            this.readLogin = readLogin;
            Run = ReadRun();
            Login = ReadLogin();
        }

        public void RequireUnchanged()
        {
            Require(Same(ReadRun(), Run), GuestRuntimeRefusal.Generation);
            Require(Same(ReadLogin(), Login), GuestRuntimeRefusal.Login);
        }

        private string ReadRun()
        {
            string value;
            try { value = readRun(vmId); }
            catch (Exception) { value = null; }
            Require(value != null && Generation.IsMatch(value), GuestRuntimeRefusal.Generation);
            // HCS was observed to report the VM ID as RuntimeId, which cannot tell runs apart.
            Guid id;
            Require(!Guid.TryParse(value, out id) || (id != vmId && id != Guid.Empty), GuestRuntimeRefusal.Generation);
            return value;
        }

        private string ReadLogin()
        {
            string value;
            try { value = readLogin(); }
            catch (Exception) { value = null; }
            Require(value != null && GuestRuntimeRegistration.Base64Url32.IsMatch(value), GuestRuntimeRefusal.Login);
            return value;
        }
    }

    private static GuestRuntimeReception Receive(IGuestRuntimeConnection connection)
    {
        GuestRuntimeReception received;
        try { received = connection.Receive(); }
        catch (Exception) { received = null; }
        Require(received != null, GuestRuntimeRefusal.Reception);
        return received;
    }

    private static bool IsRunning(Func<Guid, Guid> requireRunning, Guid vmId)
    {
        try { return requireRunning(vmId) == vmId; }
        catch (Exception) { return false; }
    }

    private static void Require(bool condition, GuestRuntimeRefusal refusal)
    {
        GuestRuntimeRefusedException.Require(condition, refusal);
    }

    private static string Ascii(byte[] bytes)
    {
        // Encoding.ASCII would silently replace other bytes with a question mark.
        foreach (byte value in bytes) Require(value >= 0x20 && value <= 0x7e, GuestRuntimeRefusal.Request);
        return Encoding.ASCII.GetString(bytes);
    }

    private static bool Same(string left, string right) { return string.Equals(left, right, StringComparison.Ordinal); }
    private static string Unquote(string value) { return Regex.Replace(value.Substring(1, value.Length - 2), @"\\(.)", "$1"); }
    private static string Quote(string value) { return "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""; }
}
