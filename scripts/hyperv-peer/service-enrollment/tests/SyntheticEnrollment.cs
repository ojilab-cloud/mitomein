using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

// Offline check driver only; do not ship with a service. The real signer runs against
// fake-cng.c, so its output is never evidence about a real key or TPM.
internal static class SyntheticEnrollment
{
    // One case per line, five base64 fields: origin, confirmed fingerprint, challenge text,
    // and the host clock before and after the signature.
    public static int Main()
    {
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] field = Array.ConvertAll(line.Split(' '), value => Encoding.UTF8.GetString(Convert.FromBase64String(value)));
            if (field.Length != 5) return 2;
            SyntheticHostKey.Healthy();
            try
            {
                Queue<long> clock = new Queue<long>(new long[] {
                    long.Parse(field[3], CultureInfo.InvariantCulture), long.Parse(field[4], CultureInfo.InvariantCulture) });
                HostRegistrationSigner signer = new HostRegistrationSigner(new HostRegistrationTrust(field[0]), field[1], clock.Dequeue);
                Console.WriteLine("packet " + SyntheticLifecycle.Within(window => signer.Sign(window, field[2])));
            }
            catch (HostRegistrationRefusedException refused) { Console.WriteLine("refused " + refused.Refusal); }
            catch (HostSignerRefusedException refused) { Console.WriteLine("refused key " + refused.Refusal); }
        }
        return 0;
    }
}
