using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

// Offline check driver only; do not ship with a service. Every "observation" here
// is a synthetic input, so its output is never evidence about a real VM.
public static class SyntheticFixture
{
    // One case per line, nine base64 fields: origin, parent, accepted VM, inventory VM,
    // inventory state, clock before lookup, clock after lookup, PoP payload, PoP signature.
    public static int Main()
    {
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] field = Array.ConvertAll(line.Split(' '),
                value => Encoding.UTF8.GetString(Convert.FromBase64String(value)));
            if (field.Length != 9) return 2;
            try
            {
                Queue<long> clock = new Queue<long>(new long[] {
                    long.Parse(field[5], CultureInfo.InvariantCulture), long.Parse(field[6], CultureInfo.InvariantCulture) });
                GuestRegistrationObservation observation = GuestRegistrationObservation.Create(
                    new GuestRegistrationTrust(field[0], field[1]), Guid.ParseExact(field[2], "D"), field[7], field[8],
                    id => field[3] == "absent" ? null : new HyperVInventoryEntry(Guid.ParseExact(field[3], "D"), field[4]),
                    clock.Dequeue);
                // Mutating one returned copy must not change the checked payload.
                Array.Clear(observation.GetPayload(), 0, 1);
                Console.WriteLine("payload " + Convert.ToBase64String(observation.GetPayload()));
            }
            catch (GuestRegistrationRefusedException refused) { Console.WriteLine("refused " + refused.Refusal); }
        }
        return 0;
    }
}
