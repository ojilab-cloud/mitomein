using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;

// Offline check driver only; do not ship with a service. Every VM, generation, connection,
// inventory answer and clock here is synthetic, so its output is never evidence about a real VM.
public static class SyntheticBinding
{
    // One case per line, fifteen base64 fields: host, guest, registered VM, workload, key,
    // accepted VM, body, request deadline, generation before and after the restart, step that the
    // restart follows, listener fault, inventory answer, clock after reception and at the end.
    // "absent" is null and "throws" is a failed lookup. Prints the payload or the refusal, then
    // the steps taken: g generation, o open, r receive, c close, t clock, i inventory.
    public static int Main()
    {
        const BindingFlags Declared = BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;
        string entries = string.Join(",", typeof(GuestRuntimeBinding).GetMembers(Declared)
            .Select(member => member.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray());
        // Create must take no received request, only the operation that receives one.
        Type[] inputs = typeof(GuestRuntimeBinding).GetMethod("Create").GetParameters().Select(input => input.ParameterType).ToArray();
        if (entries != "Create,GetPayload,RequireCurrent" || !inputs.SequenceEqual(new Type[] { typeof(GuestRuntimeRegistration),
            typeof(Func<Guid, string>), typeof(Func<Guid, IGuestRuntimeListener>), typeof(Func<Guid, Guid>), typeof(Func<long>) })) return 3;

        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            byte[][] raw = Array.ConvertAll(line.Split(' '), value => Convert.FromBase64String(value));
            if (raw.Length != 15) return 2;
            string[] field = Array.ConvertAll(raw, value => Encoding.UTF8.GetString(value));
            Host host = new Host(field, raw[6]);
            string result;
            try
            {
                GuestRuntimeBinding binding = GuestRuntimeBinding.Create(
                    new GuestRuntimeRegistration(field[0], field[1], Guid.ParseExact(field[2], "D"), field[3], field[4]),
                    host.Generation, host.Open, host.Inventory, host.Clock);
                // Mutating one returned copy must not change the checked payload.
                Array.Clear(binding.GetPayload(), 0, 1);
                result = "payload " + Convert.ToBase64String(binding.GetPayload());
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

    private sealed class Host
    {
        private readonly string[] field;
        private readonly byte[] body;
        private readonly Queue<long> clock;
        private readonly Guid registered;
        private string generation;
        public string Steps = "";

        public Host(string[] field, byte[] body)
        {
            this.field = field;
            this.body = body;
            registered = Guid.ParseExact(field[2], "D");
            clock = new Queue<long>(new long[] { Integer(field[13]), Integer(field[14]) });
            // "queued": the only connection waits on an earlier listener, then the VM restarts.
            generation = field[10] == "queued" ? field[9] : field[8];
        }

        public string Generation(Guid id) { RequireVm(id); return Step("g", () => Answer(generation)); }
        public long Clock() { return Step("t", () => clock.Dequeue()); }
        public Guid Inventory(Guid id) { RequireVm(id); return Step("i", () => Guid.ParseExact(Answer(field[12]), "D")); }

        public IGuestRuntimeListener Open(Guid id)
        {
            RequireVm(id);
            return Step("o", () =>
            {
                Fail("open-throws");
                return field[11] == "open-null" ? null : new Listener(this);
            });
        }

        private T Step<T>(string name, Func<T> action)
        {
            Steps += name;
            T value = action();
            if (field[10] == name) generation = field[9];
            return value;
        }

        private void Fail(string fault)
        {
            if (field[11] == fault) throw new InvalidOperationException("Synthetic listener failure.");
        }

        // Every lookup must concern the registered VM, never the peer of the connection.
        private void RequireVm(Guid id) { if (id != registered) throw new ArgumentException("Wrong VM."); }

        private static long Integer(string value) { return long.Parse(value, CultureInfo.InvariantCulture); }

        private sealed class Listener : IGuestRuntimeListener
        {
            private readonly Host host;
            public Listener(Host host) { this.host = host; }

            public GuestRuntimeReception Receive()
            {
                return host.Step("r", () =>
                {
                    host.Fail("receive-throws");
                    // A new listener has an empty queue, so nothing sent to an earlier one arrives.
                    if (host.field[10] == "queued") throw new TimeoutException("Synthetic empty queue.");
                    return host.field[11] == "receive-null" ? null : new GuestRuntimeReception(
                        Guid.ParseExact(host.field[5], "D"), host.body, Integer(host.field[7]));
                });
            }

            public void Dispose()
            {
                host.Step("c", () =>
                {
                    // The host may reuse its buffer once reception is over.
                    Array.Clear(host.body, 0, host.body.Length);
                    host.Fail("close-throws");
                    return 0;
                });
            }
        }
    }
}
