using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// Drives the real CNG declarations against fake-cng.c with a published example key.
// No result here is evidence about Windows, a TPM or the host key.
internal static class SignerChecks
{
    private enum Call { OpenProvider = 1, OpenKey, Export, Sign, Tbs, OpenAlgorithm, Import, Verify }
    private enum Fault { WrongKey = 1, Damaged, Short }

    [DllImport("fake")] private static extern void fake_fail(int call);
    [DllImport("fake")] private static extern void fake_fail_release(int number);
    [DllImport("fake")] private static extern void fake_signature(int fault);
    [DllImport("fake")] private static extern void fake_blob(int offset, byte value, int length);
    [DllImport("fake")] private static extern void fake_tpm(int version);
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern int fake_signatures();
    [DllImport("fake")] private static extern int fake_opened();
    [DllImport("fake")] private static extern void fake_block(int block);
    [DllImport("fake")] private static extern int fake_verify(byte[] blob, byte[] hash, byte[] signature);

    // RFC 6979 A.2.5 public point as an ECS1 blob.
    private static readonly byte[] Blob = Hex("4543533120000000"
        + "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        + "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    private static readonly string Registered = HyperVHostKeyInspection.FingerprintFromBlob(Blob);
    private static int failures;

    private static void Expect(string name, object expected, object actual)
    {
        bool passed = Equals(expected, actual);
        if (!passed) failures++;
        Console.WriteLine("{0} {1}{2}", passed ? "ok  " : "FAIL", name,
            passed ? "" : string.Format("\n  expected: {0}\n  actual:   {1}", expected, actual));
    }

    private static byte[] Hex(string text)
    {
        byte[] bytes = new byte[text.Length / 2];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = Convert.ToByte(text.Substring(i * 2, 2), 16);
        return bytes;
    }

    private static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static GuestRegistrationObservation Observe(byte challenge)
    {
        Guid vm = new Guid("11111111-2222-3333-4444-555555555555");
        byte[] nonce = new byte[32];
        nonce[0] = challenge;
        string pop = Encode(Encoding.ASCII.GetBytes("[\"mitomein-hyperv-guest-registration-v1\",\"https://broker.invalid\",\""
            + Encode(nonce) + "\",100,400,\"synthetic-parent\",\"" + vm + "\",1000,\"workload\",\"" + Encode(new byte[1952]) + "\"]"));
        return GuestRegistrationObservation.Create(new GuestRegistrationApproval(
            new GuestRegistrationTrust("https://broker.invalid", "synthetic-parent"), vm, Encode(nonce), 100, 400), vm,
            pop, Encode(new byte[3309]), delegate(Guid id) { return new HyperVInventoryEntry(id, "Running"); }, delegate { return 200; });
    }

    private static void Property(string name, byte[] value, int status = 0) { SyntheticHostKey.Property(name, value, value.Length, status); }
    private static void Property(string name, uint value) { SyntheticHostKey.Property(name, value); }

    private static byte[] Descriptor(string owner, string group, string dacl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor("O:" + owner + "G:" + group + "D:" + dacl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private delegate byte[] Signer(ServiceLifecycle.SigningWindow window, string fingerprint, out byte[] payload);

    private static byte[] SignGuest(ServiceLifecycle.SigningWindow window, string fingerprint, out byte[] payload)
    {
        GuestRegistrationObservation observation = Observe(1);
        payload = observation.GetPayload();
        return new HostObservationSigner(fingerprint).Sign(window, observation);
    }

    private static byte[] SignHost(ServiceLifecycle.SigningWindow window, string fingerprint, out byte[] payload)
    {
        return SignHost(window, fingerprint, out payload, 200, 200);
    }

    private static byte[] SignHost(ServiceLifecycle.SigningWindow window, string fingerprint, out byte[] payload, params long[] clock)
    {
        payload = null;
        string text = new HostRegistrationSigner(new HostRegistrationTrust("https://console.invalid"), fingerprint,
            new Queue<long>(clock).Dequeue).Sign(window, "{\"challenge\":\"" + Encode(new byte[32])
                + "\",\"brokerOrigin\":\"https://console.invalid\",\"issuedAt\":100,\"expiresAt\":400}");
        Match packet = Regex.Match(text, "\\A\\{\"payload\":\"([A-Za-z0-9_-]+)\",\"signature\":\"([A-Za-z0-9_-]{86})\"\\}\\z");
        payload = Decode(packet.Groups[1].Value);
        return Decode(packet.Groups[2].Value);
    }

    private static byte[] Decode(string value)
    {
        return Convert.FromBase64String(value.Replace("-", "+").Replace("_", "/") + new string('=', (4 - value.Length % 4) % 4));
    }

    // Outcome, native signature calls, then handles left open and unexpected native arguments.
    private static string Run(Signer signer, string fingerprint, Action arrange)
    {
        SyntheticHostKey.Healthy();
        arrange();
        string outcome;
        try
        {
            byte[] payload = null, signature = SyntheticLifecycle.Within(window => signer(window, fingerprint, out payload));
            using (SHA256 sha = SHA256.Create())
                outcome = signature.Length == 64 && fake_verify(Blob, sha.ComputeHash(payload), signature) == 1 ? "signed" : "invalid";
        }
        catch (HostSignerRefusedException refused) { outcome = refused.Refusal.ToString(); }
        catch (HostRegistrationRefusedException refused) { outcome = refused.Refusal.ToString(); }
        return outcome + " " + fake_signatures() + " " + (fake_open_handles() + fake_bad_calls());
    }

    // Both signers must refuse at the same boundary.
    private static void Both(string name, string expected, string fingerprint, Action arrange)
    {
        Expect(name + " (guest)", expected, Run(SignGuest, fingerprint, arrange));
        Expect(name + " (host)", expected, Run(SignHost, fingerprint, arrange));
    }

    private static void Refused(string name, HostSignerRefusal refusal, Action arrange, int signatures = 0)
    {
        Both(name, refusal + " " + signatures + " 0", Registered, arrange);
    }

    private static void CheckHostRegistration()
    {
        byte[] payload = null;
        SyntheticHostKey.Healthy();
        SyntheticLifecycle.Within(window => SignHost(window, Registered, out payload));
        Expect("host payload carries the point and report of the signing key", "[\"mitomein-hyperv-host-registration-v1\","
            + "\"https://console.invalid\",\"" + Encode(new byte[32]) + "\",100,400,\"" + Encode(HyperVHostKeyInspection.PublicPointFromBlob(Blob))
            + "\",[\"windows-pcp-tpm2-v1\",\"Microsoft Platform Crypto Provider\",true,2,true,true,0,2,true]]",
            Encoding.ASCII.GetString(payload));

        foreach (long[] clock in new[] { new long[] { 100, 399 }, new long[] { 399, 399 } })
            Expect("host clock " + string.Join(",", clock), "signed 1 0", Run(At(clock), Registered, delegate { }));
        foreach (long[] clock in new[] { new long[] { 99, 200 }, new long[] { 400, 400 } })
            Expect("host clock " + string.Join(",", clock), "Clock 0 0", Run(At(clock), Registered, delegate { }));
        // The deadline passed, or the clock moved before the challenge, while the TPM was signing.
        foreach (long[] clock in new[] { new long[] { 399, 400 }, new long[] { 200, 99 } })
            Expect("late host signature " + string.Join(",", clock), "Clock 1 0", Run(At(clock), Registered, delegate { }));
    }

    private static Signer At(long[] clock)
    {
        return delegate(ServiceLifecycle.SigningWindow window, string fingerprint, out byte[] payload)
        { return SignHost(window, fingerprint, out payload, clock); };
    }

    private static void CheckSigning()
    {
        Both("registered key signs", "signed 1 0", Registered, delegate { });

        SyntheticHostKey.Healthy();
        HostObservationSigner signer = new HostObservationSigner(Registered);
        byte[] signature = SyntheticLifecycle.Within(window => signer.Sign(window, Observe(1)));
        using (SHA256 sha = SHA256.Create())
            Expect("signature does not cover another observation", 0,
                fake_verify(Blob, sha.ComputeHash(Observe(2).GetPayload()), signature));
        Property("Export Policy", 1);
        string second = "signed";
        try { SyntheticLifecycle.Within(window => signer.Sign(window, Observe(1))); }
        catch (HostSignerRefusedException refused) { second = refused.Refusal.ToString(); }
        Expect("a key changed after one signature is refused", "Property 1", second + " " + fake_signatures());
    }

    private static void CheckIdentityAndKey()
    {
        Refused("other account", HostSignerRefusal.Identity, delegate { ServiceIdentity.Result = StopCode.NotDedicatedAccount; });
        Refused("unknown account", HostSignerRefusal.Identity, delegate { ServiceIdentity.Account = null; });
        Refused("provider unavailable", HostSignerRefusal.Provider, delegate { fake_fail((int)Call.OpenProvider); });
        foreach (uint value in new uint[] { 0, 2, 3, 0x10 })
            Refused("implementation " + value, HostSignerRefusal.Provider, delegate { Property("Impl Type", value); });
        Refused("key missing or not accessible", HostSignerRefusal.Key, delegate { fake_fail((int)Call.OpenKey); });

        foreach (string name in new[] { "Impl Type", "Key Type", "Export Policy", "Key Usage", "Security Descr", "PCP_TPM2BNAME" })
        {
            Refused(name + " unreadable", HostSignerRefusal.Property, delegate { Property(name, new byte[4], -1); });
            foreach (int length in new[] { -1, 0, 1025 })
                Refused(name + " length " + length, HostSignerRefusal.Property,
                    delegate { SyntheticHostKey.Property(name, new byte[2048], length, 0); });
        }
        Refused("Key Usage of 5 bytes", HostSignerRefusal.Property, delegate { Property("Key Usage", new byte[] { 2, 0, 0, 0, 0 }); });
        Refused("current-user key", HostSignerRefusal.Property, delegate { Property("Key Type", 0); });
        foreach (uint value in new uint[] { 1, 2, 4, 8 })
            Refused("export policy " + value, HostSignerRefusal.Property, delegate { Property("Export Policy", value); });
        foreach (uint value in new uint[] { 0, 1, 3, 6, 0xffffff })
            Refused("key usage " + value, HostSignerRefusal.Property, delegate { Property("Key Usage", value); });
    }

    private static void CheckAccess()
    {
        const string ace = "(A;;GR;;;S-1-5-80-1-2-3-4-5)";
        Refused("other owner", HostSignerRefusal.Access, delegate { Property("Security Descr", Descriptor("BA", "SY", "P" + ace)); });
        Refused("other group", HostSignerRefusal.Access, delegate { Property("Security Descr", Descriptor("SY", "BA", "P" + ace)); });
        Refused("inheritable DACL", HostSignerRefusal.Access, delegate { Property("Security Descr", Descriptor("SY", "SY", ace)); });
        Refused("additional user", HostSignerRefusal.Access,
            delegate { Property("Security Descr", Descriptor("SY", "SY", "P" + ace + "(A;;GR;;;BA)")); });
        Refused("wider access", HostSignerRefusal.Access,
            delegate { Property("Security Descr", Descriptor("SY", "SY", "P(A;;GA;;;S-1-5-80-1-2-3-4-5)")); });
        Refused("DACL for another service", HostSignerRefusal.Access,
            delegate { ServiceIdentity.Account = new SecurityIdentifier("S-1-5-80-5-4-3-2-1"); });
        Refused("malformed descriptor", HostSignerRefusal.Access, delegate { Property("Security Descr", new byte[] { 1, 2, 3 }); });
    }

    private static void CheckTpmAndPublicKey()
    {
        Refused("TPM name of 33 bytes", HostSignerRefusal.Tpm, delegate { Property("PCP_TPM2BNAME", SyntheticHostKey.Name(0x0b, 33)); });
        Refused("TPM name with another digest", HostSignerRefusal.Tpm, delegate { Property("PCP_TPM2BNAME", SyntheticHostKey.Name(0x0c, 34)); });
        Refused("TPM information unavailable", HostSignerRefusal.Tpm, delegate { fake_fail((int)Call.Tbs); });
        foreach (int version in new[] { 0, 1, 3 })
            Refused("TPM version " + version, HostSignerRefusal.Tpm, delegate { fake_tpm(version); });

        Refused("public key unavailable", HostSignerRefusal.PublicKey, delegate { fake_fail((int)Call.Export); });
        Refused("short public blob", HostSignerRefusal.PublicKey, delegate { fake_blob(0, 0x45, 71); });
        Refused("other curve or private blob", HostSignerRefusal.PublicKey, delegate { fake_blob(3, 0x32, 72); });
        Refused("unregistered public key", HostSignerRefusal.PublicKey, delegate { fake_blob(71, 0, 72); });
        Both("another registered fingerprint", "PublicKey 0 0", new string('0', 64), delegate { });
        foreach (string value in new[] { null, "", Registered.Substring(1), Registered + "\n", Registered.ToUpperInvariant() })
            Both("invalid fingerprint setting", "Configuration 0 0", value, delegate { });
    }

    private static void CheckSignature()
    {
        Refused("signing failure", HostSignerRefusal.Signature, delegate { fake_fail((int)Call.Sign); }, 1);
        foreach (Fault fault in new[] { Fault.WrongKey, Fault.Damaged, Fault.Short })
            Refused("signature fault " + fault, HostSignerRefusal.Signature, delegate { fake_signature((int)fault); }, 1);
        foreach (Call call in new[] { Call.OpenAlgorithm, Call.Import, Call.Verify })
            Refused("self-verification failure " + call, HostSignerRefusal.Signature, delegate { fake_fail((int)call); }, 1);
    }

    // No signature and no other refusal is reported while the key may still be open. Each case leaves
    // exactly the one handle open whose release failed.
    private static void CheckRelease()
    {
        foreach (int number in new[] { 1, 2 })
        {
            string name = number == 1 ? "key" : "provider";
            Both(name + " not released after signing", "Release 1 1", Registered, delegate { fake_fail_release(number); });
            Both(name + " not released after a refusal", "Release 0 1", Registered,
                delegate { Property("Export Policy", 1); fake_fail_release(number); });
        }
        Both("provider not released without a key", "Release 0 1", Registered,
            delegate { fake_fail((int)Call.OpenKey); fake_fail_release(1); });
    }

    private static string Attempt(Signer signer, ServiceLifecycle.SigningWindow window)
    {
        byte[] payload;
        try { return signer(window, Registered, out payload).Length == 64 ? "signed" : "invalid"; }
        catch (Exception refused) { return refused.GetType().Name; }
    }

    // The real signers under a real lifecycle, while the synthetic NCryptSignHash does not return.
    private static void CheckWatch(string name, Signer signer)
    {
        const string abandoned = "StartPending Running StopPending abandoned";
        foreach (bool stopped in new[] { false, true })
        {
            string label = name + (stopped ? ": stopped while signing" : ": signing limit without a stop");
            SyntheticHostKey.Healthy();
            fake_block(1);
            string late = null, next = null;
            ManualResetEvent ended = new ManualResetEvent(false);
            string events = SyntheticLifecycle.Run(stopped ? 300 : 20000, stopped ? 20000 : 300, delegate(ServiceLifecycle.SigningWindow window, Action stop)
            {
                if (stopped) new Thread(delegate()
                {
                    while (fake_signatures() == 0) Thread.Sleep(1);
                    stop();
                }).Start();
                late = Attempt(signer, window);
                next = Attempt(signer, window);
                ended.Set();
            });
            Expect(label + " ends the process", abandoned + " 1 True", events + " " + fake_signatures() + " " + (late == null));
            fake_block(0);
            ended.WaitOne(5000);
            Expect(label + ": the late signature and the next one are refused", "TimeoutException InvalidOperationException 1 0",
                late + " " + next + " " + fake_signatures() + " " + (fake_open_handles() + fake_bad_calls()));
        }

        SyntheticHostKey.Healthy();
        ServiceLifecycle.SigningWindow kept = null;
        SyntheticLifecycle.Run(5000, 5000, delegate(ServiceLifecycle.SigningWindow window, Action stop) { kept = window; });
        Expect(name + ": no key use after the watch or without a window", "InvalidOperationException ArgumentNullException 0",
            Attempt(signer, kept) + " " + Attempt(signer, null) + " " + fake_opened());
    }

    // Inspects the compiled types: a new entry point or a key-changing import must fail here.
    private static void CheckSurface()
    {
        Surface(typeof(HostObservationSigner), ".ctor(String) Sign(SigningWindow,GuestRegistrationObservation)", "");
        Surface(typeof(HostRegistrationSigner), ".ctor(HostRegistrationTrust,String,Func`1) Sign(SigningWindow,String)", "");
        Surface(typeof(PlatformHostKey), "Encode(Byte[]) RequireFingerprint(String) Sign(SigningWindow,String,GuestRegistrationObservation) "
            + "Sign(SigningWindow,String,HostRegistrationChallenge,Func`1,HostRegistrationPayload&) get_EncodedPoint() get_ProtectionReport()",
            "BCryptCloseAlgorithmProvider BCryptDestroyKey BCryptImportKeyPair "
            + "BCryptOpenAlgorithmProvider BCryptVerifySignature NCryptExportKey NCryptFreeObject NCryptGetProperty NCryptOpenKey "
            + "NCryptOpenStorageProvider NCryptSignHash Tbsi_GetDeviceInfo");
        // Only a key that is open and checked can supply the point and the report.
        Surface(typeof(HostRegistrationPayload), "Create(HostRegistrationChallenge,PlatformHostKey,Func`1) GetPayload()", "");
        // No constructor may appear here: only a lifecycle can supply a window.
        Surface(typeof(ServiceLifecycle.SigningWindow), "Close() CreateFor(ServiceLifecycle) Remaining() Run(Func`1)", "");
        Expect("no key signer fits the transport without a window", "False False",
            typeof(IGuestRegistrationObservationSigner).IsAssignableFrom(typeof(HostObservationSigner)) + " "
            + typeof(IGuestRegistrationObservationSigner).IsAssignableFrom(typeof(HostRegistrationSigner)));
    }

    private static void Surface(Type type, string expectedEntries, string expectedImports)
    {
        const BindingFlags all = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic
            | BindingFlags.DeclaredOnly;
        List<string> entries = new List<string>();
        SortedSet<string> imports = new SortedSet<string>(StringComparer.Ordinal);
        foreach (MethodBase member in type.GetMembers(all).OfTypeMethod())
        {
            if ((member.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(member.Name);
            if (member.IsPrivate) continue;
            entries.Add(member.Name + "(" + string.Join(",", Array.ConvertAll(member.GetParameters(),
                delegate(ParameterInfo p) { return p.ParameterType.Name; })) + ")");
        }
        entries.Sort(StringComparer.Ordinal);
        Expect("entry points of " + type.Name, expectedEntries, string.Join(" ", entries));
        Expect("native imports of " + type.Name, expectedImports, string.Join(" ", imports));
    }

    private static IEnumerable<MethodBase> OfTypeMethod(this MemberInfo[] members)
    {
        foreach (MemberInfo member in members)
        {
            MethodBase method = member as MethodBase;
            if (method != null) yield return method;
        }
    }

    public static int Main()
    {
        CheckSurface();
        CheckSigning();
        CheckWatch("guest", SignGuest);
        CheckWatch("host", SignHost);
        CheckHostRegistration();
        CheckIdentityAndKey();
        CheckAccess();
        CheckTpmAndPublicKey();
        CheckSignature();
        CheckRelease();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
