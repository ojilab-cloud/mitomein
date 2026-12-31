using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;

// Offline check driver only; do not ship with a service. Every VM, login, connection
// and clock here is synthetic, so its output is never evidence about a real VM.
public static class SyntheticBinding
{
    // One case per line, sixteen base64 fields: host, guest, registered VM, workload, key,
    // accepted VM, body, request deadline, login generation before and after a change, step that the
    // change follows, connection fault, clock after reception, at the end of Create and at the end
    // of Answer, and when the login was verified ("+1": one second later after the change). "absent" is null and "throws" is a failed lookup. Prints the payload that was sent
    // or the refusal, then the steps taken: l login generation, r receive, t clock, c confirm,
    // s respond.
    public static int Main()
    {
        const BindingFlags Declared = BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;
        string entries = string.Join(",", typeof(GuestRuntimeBinding).GetMembers(Declared)
            .Select(member => member.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray());
        // Create must take no received request, only the operation that receives one.
        Type[] inputs = typeof(GuestRuntimeBinding).GetMethod("Create").GetParameters().Select(input => input.ParameterType).ToArray();
        if (entries != "Answer,Create,GetPayload,RequireCurrent" || !inputs.SequenceEqual(new Type[] { typeof(GuestRuntimeRegistration),
            typeof(Func<VerifiedLogin>), typeof(IGuestRuntimeConnection), typeof(Func<long>) })) return 3;

        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            byte[][] raw = Array.ConvertAll(line.Split(' '), value => Convert.FromBase64String(value));
            if (raw.Length != 16) return 2;
            string[] field = Array.ConvertAll(raw, value => Encoding.UTF8.GetString(value));
            Host host = new Host(field, raw[6]);
            string result;
            try
            {
                GuestRuntimeBinding binding = GuestRuntimeBinding.Create(
                    new GuestRuntimeRegistration(field[0], field[1], Guid.ParseExact(field[2], "D"), field[3], field[4]),
                    host.Login, host, host.Clock);
                // Mutating one returned copy must not change the checked payload.
                Array.Clear(binding.GetPayload(), 0, 1);
                byte[] signature = new byte[64];
                binding.Answer(signature, host.Clock);
                if (host.Signature != signature) return 4;
                result = "payload " + Convert.ToBase64String(host.Payload);
                string steps = host.Steps;
                try { binding.Answer(signature, host.Clock); return 5; }
                catch (GuestRuntimeRefusedException again)
                {
                    if (again.Refusal != GuestRuntimeRefusal.Response || host.Steps != steps) return 6;
                }
            }
            catch (GuestRuntimeRefusedException refused) { result = "refused " + refused.Refusal; }
            Console.WriteLine(result + " " + host.Steps);
        }
        return 0;
    }

    internal static string Answer(string value)
    {
        if (value == "throws") throw new InvalidOperationException("Synthetic lookup failure.");
        return value == "absent" ? null : value;
    }

    private sealed class Host : IGuestRuntimeConnection
    {
        private readonly string[] field;
        private readonly byte[] body;
        private readonly Queue<long> clock;
        private bool changed;
        public string Steps = "";
        public byte[] Payload, Signature;

        public Host(string[] field, byte[] body)
        {
            this.field = field;
            this.body = body;
            clock = new Queue<long>(new long[] { Integer(field[12]), Integer(field[13]), Integer(field[14]) });
        }

        public VerifiedLogin Login()
        {
            return Step("l", () =>
            {
                string generation = SyntheticBinding.Answer(field[changed ? 9 : 8]);
                long verifiedAt = Integer(field[15].Replace("+1", "")) + (changed && field[15].EndsWith("+1") ? 1 : 0);
                return generation == null ? null : new VerifiedLogin(generation, verifiedAt);
            });
        }
        public long Clock() { return Step("t", () => clock.Dequeue()); }

        public Guid PeerVmId { get { return Guid.ParseExact(field[5], "D"); } }

        public GuestRuntimeReception Receive()
        {
            return Step("r", () =>
            {
                Fail("receive-throws");
                if (field[11] == "receive-null") return null;
                GuestRuntimeReception received = new GuestRuntimeReception(body, Integer(field[7]));
                // The host may reuse its buffer once reception is over.
                Array.Clear(body, 0, body.Length);
                return received;
            });
        }

        public void Confirm() { Step("c", () => { Fail("confirm-throws"); return 0; }); }

        public void Respond(byte[] payload, byte[] signature)
        {
            Step("s", () => { Fail("respond-throws"); Payload = payload; Signature = signature; return 0; });
        }

        private T Step<T>(string name, Func<T> action)
        {
            Steps += name;
            T value = action();
            if (field[10] == name) changed = true;
            return value;
        }

        private void Fail(string fault)
        {
            if (field[11] == fault) throw new InvalidOperationException("Synthetic connection failure.");
        }

        private static long Integer(string value) { return long.Parse(value, CultureInfo.InvariantCulture); }
    }
}
