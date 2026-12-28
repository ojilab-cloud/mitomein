using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

// Drives the real CNG declarations against fake-cng.c with a published example key.
// No result here is evidence about Windows, a TPM or the host key.
internal static class SignerChecks
{
    private enum Call { OpenProvider = 1, OpenKey, Export, Sign, Tbs, OpenAlgorithm, Import, Verify }
    private enum Fault { WrongKey = 1, Damaged, Short }

    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_property(string name, byte[] value, int length, int status);
    [DllImport("fake")] private static extern void fake_fail(int call);
    [DllImport("fake")] private static extern void fake_signature(int fault);
    [DllImport("fake")] private static extern void fake_blob(int offset, byte value, int length);
    [DllImport("fake")] private static extern void fake_tpm(int version);
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern int fake_signatures();
    [DllImport("fake")] private static extern int fake_verify(byte[] blob, byte[] hash, byte[] signature);

    // RFC 6979 A.2.5 public point as an ECS1 blob.
    private static readonly byte[] Blob = Hex("4543533120000000"
        + "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        + "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    private static readonly string Registered = HyperVHostKeyInspection.FingerprintFromBlob(Blob);
    private static readonly SecurityIdentifier Service = new SecurityIdentifier("S-1-5-80-1-2-3-4-5");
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
        return GuestRegistrationObservation.Create(new GuestRegistrationTrust("https://broker.invalid", "synthetic-parent"), vm,
            pop, Encode(new byte[3309]), delegate(Guid id) { return new HyperVInventoryEntry(id, "Running"); }, delegate { return 200; });
    }

    private static void Property(string name, byte[] value, int status = 0) { fake_property(name, value, value.Length, status); }
    private static void Property(string name, uint value) { Property(name, BitConverter.GetBytes(value)); }

    private static byte[] Name(byte algorithm, int length)
    {
        byte[] name = new byte[length];
        name[1] = algorithm;
        return name;
    }

    private static byte[] Descriptor(string owner, string group, string dacl)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor("O:" + owner + "G:" + group + "D:" + dacl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void Healthy()
    {
        fake_reset();
        ServiceIdentity.Result = StopCode.None;
        ServiceIdentity.Account = Service;
        Property("Impl Type", 0x11);
        Property("Key Type", 0x20);
        Property("Export Policy", 0);
        Property("Key Usage", 2);
        Property("Security Descr", HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(Service.Value));
        Property("PCP_TPM2BNAME", Name(0x0b, 34));
    }

    // Outcome, native signature calls, then handles left open and unexpected native arguments.
    private static string Run(string fingerprint, Action arrange)
    {
        Healthy();
        arrange();
        string outcome;
        try
        {
            GuestRegistrationObservation observation = Observe(1);
            byte[] signature = new HostObservationSigner(fingerprint).Sign(observation);
            using (SHA256 sha = SHA256.Create())
                outcome = signature.Length == 64 && fake_verify(Blob, sha.ComputeHash(observation.GetPayload()), signature) == 1
                    ? "signed" : "invalid";
        }
        catch (HostSignerRefusedException refused) { outcome = refused.Refusal.ToString(); }
        return outcome + " " + fake_signatures() + " " + (fake_open_handles() + fake_bad_calls());
    }

    private static void Refused(string name, HostSignerRefusal refusal, Action arrange, int signatures = 0)
    {
        Expect(name, refusal + " " + signatures + " 0", Run(Registered, arrange));
    }

    private static void CheckSigning()
    {
        Expect("registered key signs the observation", "signed 1 0", Run(Registered, delegate { }));

        Healthy();
        HostObservationSigner signer = new HostObservationSigner(Registered);
        byte[] signature = signer.Sign(Observe(1));
        using (SHA256 sha = SHA256.Create())
            Expect("signature does not cover another observation", 0,
                fake_verify(Blob, sha.ComputeHash(Observe(2).GetPayload()), signature));
        Property("Export Policy", 1);
        string second = "signed";
        try { signer.Sign(Observe(1)); }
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
                    delegate { fake_property(name, new byte[2048], length, 0); });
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
        Refused("TPM name of 33 bytes", HostSignerRefusal.Tpm, delegate { Property("PCP_TPM2BNAME", Name(0x0b, 33)); });
        Refused("TPM name with another digest", HostSignerRefusal.Tpm, delegate { Property("PCP_TPM2BNAME", Name(0x0c, 34)); });
        Refused("TPM information unavailable", HostSignerRefusal.Tpm, delegate { fake_fail((int)Call.Tbs); });
        foreach (int version in new[] { 0, 1, 3 })
            Refused("TPM version " + version, HostSignerRefusal.Tpm, delegate { fake_tpm(version); });

        Refused("public key unavailable", HostSignerRefusal.PublicKey, delegate { fake_fail((int)Call.Export); });
        Refused("short public blob", HostSignerRefusal.PublicKey, delegate { fake_blob(0, 0x45, 71); });
        Refused("other curve or private blob", HostSignerRefusal.PublicKey, delegate { fake_blob(3, 0x32, 72); });
        Refused("unregistered public key", HostSignerRefusal.PublicKey, delegate { fake_blob(71, 0, 72); });
        Expect("another registered fingerprint", "PublicKey 0 0", Run(new string('0', 64), delegate { }));
        foreach (string value in new[] { null, "", Registered.Substring(1), Registered + "\n", Registered.ToUpperInvariant() })
            Expect("invalid fingerprint setting", "Configuration 0 0", Run(value, delegate { }));
    }

    private static void CheckSignature()
    {
        Refused("signing failure", HostSignerRefusal.Signature, delegate { fake_fail((int)Call.Sign); }, 1);
        foreach (Fault fault in new[] { Fault.WrongKey, Fault.Damaged, Fault.Short })
            Refused("signature fault " + fault, HostSignerRefusal.Signature, delegate { fake_signature((int)fault); }, 1);
        foreach (Call call in new[] { Call.OpenAlgorithm, Call.Import, Call.Verify })
            Refused("self-verification failure " + call, HostSignerRefusal.Signature, delegate { fake_fail((int)call); }, 1);
    }

    // Inspects the compiled type: a new entry point or a key-changing import must fail here.
    private static void CheckSurface()
    {
        const BindingFlags all = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic
            | BindingFlags.DeclaredOnly;
        List<string> entries = new List<string>();
        SortedSet<string> imports = new SortedSet<string>(StringComparer.Ordinal);
        foreach (MethodBase member in typeof(HostObservationSigner).GetMembers(all).OfTypeMethod())
        {
            if ((member.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(member.Name);
            if (member.IsPrivate) continue;
            entries.Add(member.Name + "(" + string.Join(",", Array.ConvertAll(member.GetParameters(),
                delegate(ParameterInfo p) { return p.ParameterType.Name; })) + ")");
        }
        entries.Sort(StringComparer.Ordinal);
        Expect("entry points of the signer", ".ctor(String) Sign(GuestRegistrationObservation)", string.Join(" ", entries));
        Expect("native imports of the signer", "BCryptCloseAlgorithmProvider BCryptDestroyKey BCryptImportKeyPair "
            + "BCryptOpenAlgorithmProvider BCryptVerifySignature NCryptExportKey NCryptFreeObject NCryptGetProperty NCryptOpenKey "
            + "NCryptOpenStorageProvider NCryptSignHash Tbsi_GetDeviceInfo", string.Join(" ", imports));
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
        CheckIdentityAndKey();
        CheckAccess();
        CheckTpmAndPublicKey();
        CheckSignature();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
