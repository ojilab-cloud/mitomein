using System;

// Signs guest registration observations with the existing fixed machine key, and nothing else.
// No product code constructs it. Every call opens and checks the key again.
internal sealed class HostObservationSigner : IGuestRegistrationObservationSigner
{
    private readonly string fingerprint;

    /// <param name="registeredFingerprint">Lowercase hex SHA-256 of the uncompressed public point
    /// that the Human confirmed at host registration. Must never come from the key itself, a
    /// guest or a response.</param>
    public HostObservationSigner(string registeredFingerprint)
    {
        fingerprint = PlatformHostKey.RequireFingerprint(registeredFingerprint);
    }

    /// <summary>Returns 64 bytes of P1363 r || s, or throws. The CNG calls cannot be cancelled,
    /// so this does not bound its own duration.</summary>
    public byte[] Sign(GuestRegistrationObservation observation)
    {
        if (observation == null) throw new ArgumentNullException("observation");
        return PlatformHostKey.Sign(fingerprint, observation);
    }
}
