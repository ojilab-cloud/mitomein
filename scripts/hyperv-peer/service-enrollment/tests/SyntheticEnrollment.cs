using System;
using System.Globalization;
using System.Security.Principal;
using System.Text;

// Offline check driver only; do not ship with a service. Every reading here is a
// synthetic input, so its output is never evidence about a real key or TPM.
internal static class SyntheticEnrollment
{
    private static readonly SecurityIdentifier Service = new SecurityIdentifier("S-1-5-80-1-2-3-4-5");

    // One case per line, five base64 fields: origin, challenge text, host clock,
    // public blob (base64 again) and the name of the one reading to change.
    public static int Main()
    {
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] field = Array.ConvertAll(line.Split(' '), value => Encoding.UTF8.GetString(Convert.FromBase64String(value)));
            if (field.Length != 5) return 2;
            try
            {
                HostRegistrationTrust trust = new HostRegistrationTrust(field[0]);
                HostKeyReadings readings = Change(field[4], Convert.FromBase64String(field[3]));
                HostRegistrationPayload payload = HostRegistrationPayload.Create(trust, field[1],
                    HostKeyProtection.Verify(readings, Service), () => long.Parse(field[2], CultureInfo.InvariantCulture));
                // Mutating one returned copy must not change the checked payload.
                Array.Clear(payload.GetPayload(), 0, 1);
                Console.WriteLine("payload {0} {1} {2}", Convert.ToBase64String(payload.GetPayload()), payload.Fingerprint, payload.ExpiresAt);
            }
            catch (HostRegistrationRefusedException refused) { Console.WriteLine("refused " + refused.Refusal); }
        }
        return 0;
    }

    private static HostKeyReadings Change(string name, byte[] blob)
    {
        HostKeyReadings r = new HostKeyReadings
        {
            ProviderName = "Microsoft Platform Crypto Provider", ProviderImplementation = 1, TpmVersion = 2,
            PcpTpm2Name = new byte[34], KeyType = 0x20, ExportPolicy = 0, KeyUsage = 2,
            OwnerGroupDacl = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(Service.Value), PublicBlob = blob
        };
        r.PcpTpm2Name[1] = 0x0b;
        switch (name)
        {
            case "none": break;
            case "nothing-read": return new HostKeyReadings { PublicBlob = blob };
            case "provider-missing": r.ProviderName = null; break;
            case "provider-software": r.ProviderName = "Microsoft Software Key Storage Provider"; break;
            case "implementation-missing": r.ProviderImplementation = null; break;
            case "implementation-software": r.ProviderImplementation = 2; break;
            case "implementation-both": r.ProviderImplementation = 3; break;
            case "tpm-missing": r.TpmVersion = null; break;
            case "tpm-1.2": r.TpmVersion = 1; break;
            case "name-missing": r.PcpTpm2Name = null; break;
            case "name-empty": r.PcpTpm2Name = new byte[0]; break;
            case "name-algorithm": r.PcpTpm2Name[1] = 0x04; break;
            case "type-missing": r.KeyType = null; break;
            case "type-user": r.KeyType = 0; break;
            case "export-missing": r.ExportPolicy = null; break;
            case "export-allowed": r.ExportPolicy = 1; break;
            case "usage-missing": r.KeyUsage = null; break;
            case "usage-all": r.KeyUsage = 0xffffff; break;
            case "access-missing": r.OwnerGroupDacl = null; break;
            case "access-other-service":
                r.OwnerGroupDacl = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor("S-1-5-80-1-2-3-4-6"); break;
            case "blob-missing": r.PublicBlob = null; break;
            case "blob-short": r.PublicBlob = new byte[71]; break;
            default: throw new ArgumentException("Unknown reading.");
        }
        return r;
    }
}
