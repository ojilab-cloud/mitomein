using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

// Offline check driver only; do not ship with a service. Winsock is replaced by
// synthetic-winsock.c. The signer below returns a marker, or passes the payload to
// the calling check, which holds a throwaway key. Neither is a service signer.
public static class SyntheticTransport
{
    [DllImport("Ws2_32.dll")]
    private static extern void synthetic_reset(byte[] vm, int family, byte[] request, int length,
        int receiveChunk, int end, int delay, int sendChunk, int resetOnSend);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_fail(int stage, int code, int count);
    [DllImport("Ws2_32.dll")] private static extern int synthetic_accept_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_startups();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_open();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_bad_calls();
    [DllImport("Ws2_32.dll")] private static extern int synthetic_sent(byte[] output);
    [DllImport("Ws2_32.dll")] private static extern void synthetic_service(byte[] output);

    private sealed class MarkerSigner : IGuestRegistrationObservationSigner
    {
        internal int Calls;
        internal Func<byte[], byte[]> Behavior;
        public byte[] Sign(GuestRegistrationObservation observation)
        {
            Calls++;
            return Behavior(observation.GetPayload());
        }
    }

    private static byte[] Marker(byte[] payload)
    {
        using (SHA512 sha = SHA512.Create()) return sha.ComputeHash(payload);
    }

    // One case per line: space-separated name=base64 fields. All fields are required.
    public static int Main()
    {
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            Dictionary<string, byte[]> fields = line.Split(' ').Select(part => part.Split(new[] { '=' }, 2))
                .ToDictionary(pair => pair[0], pair => Convert.FromBase64String(pair[1]));
            Func<string, string> text = name => Encoding.UTF8.GetString(fields[name]);
            Func<string, int> number = name => int.Parse(text(name), CultureInfo.InvariantCulture);
            synthetic_reset(Guid.Parse(text("vm")).ToByteArray(), number("family"), fields["request"], fields["request"].Length,
                number("chunk"), number("end"), number("delay"), number("sendChunk"), number("sendReset"));
            synthetic_fail(number("failStage"), number("failCode"), number("failCount"));

            int lookups = 0;
            Guid looked = Guid.Empty;
            string outcome;
            long now = long.Parse(text("now"), CultureInfo.InvariantCulture);
            Stopwatch elapsed = Stopwatch.StartNew();
            using (CancellationTokenSource stop = new CancellationTokenSource())
            {
                Func<Guid, HyperVInventoryEntry> inventory = id =>
                {
                    lookups++;
                    looked = id;
                    switch (text("inventory"))
                    {
                        case "running": return new HyperVInventoryEntry(id, "Running");
                        case "paused": return new HyperVInventoryEntry(id, "Paused");
                        case "null": return null;
                        case "stop": stop.Cancel(); return new HyperVInventoryEntry(id, "Running");
                        default: throw new InvalidOperationException();
                    }
                };
                MarkerSigner signer = new MarkerSigner { Behavior = payload =>
                {
                    switch (text("signer"))
                    {
                        case "marker": return Marker(payload);
                        case "external":
                            Console.WriteLine("sign " + Convert.ToBase64String(payload));
                            return Convert.FromBase64String(Console.In.ReadLine());
                        case "short": return new byte[63];
                        case "null": return null;
                        case "stop": stop.Cancel(); return Marker(payload);
                        case "late": now = long.Parse(text("later"), CultureInfo.InvariantCulture); return Marker(payload);
                        case "slow": Thread.Sleep(1100); return Marker(payload);
                        default: throw new InvalidOperationException();
                    }
                } };
                if (number("stopAfter") > 0) stop.CancelAfter(number("stopAfter"));
                using (HyperVRegistrationListener listener = new HyperVRegistrationListener(number("port"), number("seconds")))
                {
                    try
                    {
                        HyperVRegistrationPeer peer = listener.Accept(stop.Token);
                        GuestRegistrationResult result = GuestRegistrationExchange.Answer(peer,
                            new GuestRegistrationApproval(new GuestRegistrationTrust(text("origin"), text("host")), Guid.Parse(text("approvedVm")), text("challenge"),
                                long.Parse(text("issuedAt"), CultureInfo.InvariantCulture), long.Parse(text("expiresAt"), CultureInfo.InvariantCulture)),
                            inventory, () => now, signer);
                        outcome = result.Outcome + (result.Refusal.HasValue ? ":" + result.Refusal.Value : "");
                        // The connection must already be closed while the listener stays open.
                        if (synthetic_open() != 1) outcome += ":leaked-peer";
                        peer.Dispose();
                    }
                    catch (OperationCanceledException) { outcome = "AcceptStopped"; }
                    catch (Win32Exception failed) { outcome = "ListenerFailed:" + failed.NativeErrorCode; }
                }
                byte[] sent = new byte[65536], service = new byte[16];
                int length = synthetic_sent(sent);
                synthetic_service(service);
                Console.WriteLine(string.Join(" ", outcome, lookups, looked, signer.Calls, synthetic_open(), synthetic_startups(),
                    synthetic_bad_calls(), elapsed.ElapsedMilliseconds, new Guid(service), synthetic_accept_calls(), "=" + Convert.ToBase64String(sent, 0, length)));
            }
        }
        return 0;
    }
}
