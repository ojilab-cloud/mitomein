using System;
using System.Collections.Generic;
using System.Linq.Expressions;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;

internal static class KeyTrialChecks
{
    private const int Provider = 0, Unfinished = 1, Finished = 2, Reopened = 3;
    private const int Before = 1, After = 2, Failure = unchecked((int)0x80090020);
    // SHA-256 of the P-256 base point, as published in inspect-host-key.ps1.
    private const string Fingerprint = "698bea63dc44a344663ff1429aea10842df27b6b991ef25866b2c6c02cdcc5be";
    private const string Service = MachineKeyTrialTarget.ServiceSid;

    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_foreign();
    [DllImport("fake")] private static extern void fake_fault(int at, int mode, int status);
    [DllImport("fake")] private static extern void fake_answer(string name, int phase, byte[] value, int length, int status);
    [DllImport("fake")] private static extern int fake_stored();
    [DllImport("fake")] private static extern int fake_deletions();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern IntPtr fake_bad();
    [DllImport("fake")] private static extern IntPtr fake_trace();
    [DllImport("fake")] private static extern int fake_open_handles();

    private static int failures, uses;

    private static void Expect(bool condition, string what)
    {
        if (condition) return;
        failures++;
        Console.WriteLine("FAILED " + what);
    }

    private static string[] Trace()
    {
        return Marshal.PtrToStringAnsi(fake_trace()).Split(new[] { (char)59 }, StringSplitOptions.RemoveEmptyEntries);
    }

    private static void Reset()
    {
        fake_reset();
        ElevatedCaller.Allowed = true;
        uses = 0;
    }

    // Runs the trial, then checks what must hold after every run, whatever went wrong.
    private static MachineKeyTrialReport Run(string what, Func<ServiceKeyVerdict> use)
    {
        MachineKeyTrialReport report = MachineKeyTrial.Run(delegate(string fingerprint, byte[] point)
        {
            uses++;
            Expect(fingerprint == Fingerprint && point.Length == 65 && point[0] == 4 && Sha256(point) == Fingerprint,
                what + ": public key");
            Expect(fake_stored() == 1 && fake_deletions() == 0, what + ": the key exists while it is used");
            return use();
        });
        string text = what + ": " + report;
        int stored = fake_stored();
        Expect(fake_bad_calls() == 0, text + ": " + Marshal.PtrToStringAnsi(fake_bad()));
        Expect(fake_open_handles() == 0, text + ": open handles");
        Expect(uses <= 1 && fake_deletions() <= 1, text + ": no second use or deletion");
        Expect(stored != 1 || report.MayRemain, text + ": a remaining key is reported");
        Expect(report.UseStarted == (uses == 1), text + ": lending is reported");
        Expect(fake_deletions() == 0 || uses == 0 || report.Service == ServiceKeyVerdict.Passed
            || report.Service == ServiceKeyVerdict.Failed, text + ": deleted while perhaps in use");
        Expect(!report.Passed || (uses == 1 && stored == 0 && report.Service == ServiceKeyVerdict.Passed
            && (report.Reopen == KeyReopen.Same || report.Reopen == KeyReopen.Denied)), text + ": passed without proof");
        Expect(report.CreateAttempted == (Array.IndexOf(Trace(), "create") >= 0), text + ": creation is reported");
        Expect(report.ToString().Contains("initialProtection=unconfirmed"), text + ": the limit is stated");
        return report;
    }

    private static MachineKeyTrialReport Run(string what) { return Run(what, delegate { return ServiceKeyVerdict.Passed; }); }

    private static void ExpectStop(string what, KeyTrialStage stage, bool mayRemain, int deletions)
    {
        MachineKeyTrialReport report = Run(what);
        Expect(report.Stage == stage && report.MayRemain == mayRemain && fake_deletions() == deletions && uses == 0 && !report.Passed,
            what + ": " + report);
    }

    private static byte[] Descriptor(string sddl)
    {
        // Mono cannot parse an empty DACL, so one is made by removing the only entry.
        bool empty = sddl.EndsWith("D:P", StringComparison.Ordinal);
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(empty ? sddl + "(A;;GR;;;BA)" : sddl);
        if (empty) descriptor.DiscretionaryAcl.RemoveAce(0);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void Answer(string name, int phase, byte[] value) { fake_answer(name, phase, value, value.Length, 0); }
    private static void Answer(string name, int phase, uint value) { Answer(name, phase, BitConverter.GetBytes(value)); }

    private static void CheckSuccess()
    {
        Reset();
        MachineKeyTrialReport report = Run("success");
        Expect(report.Passed && !report.MayRemain && report.DeleteStatus == 0 && fake_deletions() == 1, "success: " + report);
    }

    private static void CheckRefusedBeforeCreation()
    {
        Reset();
        ElevatedCaller.Allowed = false;
        ExpectStop("caller", KeyTrialStage.Caller, false, 0);
        Expect(Trace().Length == 0, "caller: no native call");

        foreach (uint support in new uint[] { 0, 2 })
        {
            Reset();
            Answer("Security Descr Support", Provider, support);
            ExpectStop("support " + support, KeyTrialStage.Provider, false, 0);
        }
        foreach (uint implementation in new uint[] { 0, 2, 3 })
        {
            Reset();
            Answer("Impl Type", Provider, implementation);
            ExpectStop("implementation " + implementation, KeyTrialStage.Provider, false, 0);
        }
        Reset();
        Answer("TPM", Provider, 1);
        ExpectStop("TPM 1.2", KeyTrialStage.Provider, false, 0);
    }

    private static void CheckExistingKey()
    {
        Reset();
        fake_foreign();
        ExpectStop("name in use", KeyTrialStage.Create, false, 0);
        Expect(fake_stored() == 2 && Array.IndexOf(Trace(), "open") < 0, "name in use: neither opened nor removed");
    }

    private static readonly string[] WrongDescriptors = {
        "O:SYG:SYD:P(A;;0x120089;;;" + Service + ")", "O:SYG:SYD:P(A;;GA;;;" + Service + ")",
        "O:SYG:SYD:AI(A;;GR;;;" + Service + ")", "O:BAG:SYD:P(A;;GR;;;" + Service + ")",
        "O:SYG:BAD:P(A;;GR;;;" + Service + ")", "O:SYG:SYD:P", "O:SYG:SYD:P(A;;GR;;;BA)",
        "O:SYG:SYD:P(A;;GR;;;" + Service + ")(A;;GR;;;BA)",
    };

    // The same wrong value must stop the trial at each of the three readings.
    private static void CheckProtection()
    {
        KeyTrialStage[] stages = { KeyTrialStage.Protect, KeyTrialStage.Inspect, KeyTrialStage.Reopen };
        for (int phase = Unfinished; phase <= Reopened; phase++)
        {
            KeyTrialStage stage = stages[phase - 1];
            // An unfinished key is only released; a stored one is ours to delete.
            bool unfinished = phase == Unfinished;
            foreach (string sddl in WrongDescriptors)
            {
                Reset();
                Answer("Security Descr", phase, Descriptor(sddl));
                ExpectStop(stage + " " + sddl, stage, unfinished, unfinished ? 0 : 1);
            }
            Reset();
            Answer("Security Descr", phase, new byte[] { 1, 0, 4 });
            ExpectStop(stage + " malformed descriptor", stage, unfinished, unfinished ? 0 : 1);
            foreach (string name in new[] { "Export Policy", "Key Usage", "Key Type" })
            {
                if (unfinished && name == "Key Type") continue;
                Reset();
                Answer(name, phase, 3);
                ExpectStop(stage + " " + name, stage, unfinished, unfinished ? 0 : 1);
                Reset();
                Answer(name, phase, new byte[3]);
                ExpectStop(stage + " short " + name, stage, unfinished, unfinished ? 0 : 1);
            }
        }

        Reset();
        Answer("Security Descr", Finished, Descriptor(WrongDescriptors[0]));
        MachineKeyTrialReport mapped = Run("mapped mask");
        Expect(mapped.RefusedDescriptor.Contains("aces=1") && mapped.RefusedDescriptor.Contains(":0x00120089:service=True"),
            "mapped mask: " + mapped);
        Reset();
        Answer("Security Descr", Reopened, Descriptor("O:S-1-5-21-1-2-3-1001G:SYD:P(A;;GR;;;S-1-5-21-1-2-3-1001)"));
        MachineKeyTrialReport other = Run("other account");
        Expect(other.Reopen == KeyReopen.Altered && !other.ToString().Contains("S-1-5-21"), "other account: " + other);
    }

    private static void CheckIdentity()
    {
        byte[] name = new byte[34];
        name[1] = 0x0b;
        byte[] shortName = new byte[33], sha1Name = new byte[34];
        shortName[1] = 0x0b;
        sha1Name[1] = 4;
        foreach (byte[] wrong in new[] { shortName, sha1Name })
        {
            Reset();
            Answer("PCP_TPM2BNAME", Finished, wrong);
            ExpectStop("TPM name", KeyTrialStage.Inspect, false, 1);
        }
        Reset();
        Answer("blob", Finished, new byte[72]);
        ExpectStop("not a P-256 blob", KeyTrialStage.Inspect, false, 1);

        byte[] otherKey = new byte[72];
        Encoding.ASCII.GetBytes("ECS1").CopyTo(otherKey, 0);
        otherKey[4] = 32;
        Reset();
        Answer("blob", Reopened, otherKey);
        // Another key under the name: deleting could remove it, so ours is left and reported.
        ExpectStop("another key", KeyTrialStage.Reopen, true, 0);
        foreach (int status in new[] { Failure, 0 })
        {
            Reset();
            Answer("blob", Reopened, otherKey);
            fake_answer("PCP_TPM2BNAME", Reopened, shortName, shortName.Length, status);
            MachineKeyTrialReport mismatch = Run("changed public key and unreadable or short TPM name");
            Expect(mismatch.Reopen == KeyReopen.Different && mismatch.Stage == KeyTrialStage.Reopen
                && !mismatch.Passed && mismatch.MayRemain && uses == 0 && fake_deletions() == 0,
                "lost public key mismatch: " + mismatch);
        }
        Reset();
        Answer("PCP_TPM2BNAME", Reopened, name);
        ExpectStop("another TPM name", KeyTrialStage.Reopen, true, 0);
    }

    private static void CheckReopenDenied()
    {
        int reopenCall = Array.IndexOf(SuccessTrace(), "open") + 1;
        foreach (int status in new[] { unchecked((int)0x80090010), unchecked((int)0x80070005) })
        {
            Reset();
            fake_fault(reopenCall, Before, status);
            MachineKeyTrialReport report = Run("denied");
            Expect(report.Passed && report.Reopen == KeyReopen.Denied && report.ReopenStatus == status && uses == 1,
                "denied: " + report);
            // The denial is not a confirmation: without that of the service the trial fails.
            Reset();
            fake_fault(reopenCall, Before, status);
            report = Run("denied and unknown", delegate { return ServiceKeyVerdict.Unknown; });
            Expect(!report.Passed && report.Stage == KeyTrialStage.Use && report.MayRemain && fake_deletions() == 0,
                "denied and unknown: " + report);
            // Opened, but denied while reading: ambiguous, so it stops before the service.
            Reset();
            fake_fault(reopenCall + 1, Before, status);
            ExpectStop("denied reading", KeyTrialStage.Reopen, false, 1);
        }
    }

    private static void CheckUse()
    {
        foreach (ServiceKeyVerdict verdict in new[] { ServiceKeyVerdict.Unknown, ServiceKeyVerdict.Failed,
            ServiceKeyVerdict.DifferentKey, (ServiceKeyVerdict)99 })
        {
            Reset();
            MachineKeyTrialReport refused = Run("service " + verdict, delegate { return verdict; });
            bool kept = verdict != ServiceKeyVerdict.Failed;
            Expect(refused.Stage == KeyTrialStage.Use && refused.Service == verdict && !refused.Passed
                && refused.MayRemain == kept && fake_deletions() == (kept ? 0 : 1), "service: " + refused);
        }
        Reset();
        MachineKeyTrialReport thrown = Run("failed use", delegate { throw new InvalidOperationException("detail"); });
        Expect(thrown.Stage == KeyTrialStage.Use && thrown.Service == ServiceKeyVerdict.Unknown && thrown.MayRemain
            && fake_deletions() == 0
            && !thrown.ToString().Contains("detail"), "failed use: " + thrown);
        Reset();
        try { MachineKeyTrial.Run(null); Expect(false, "null use"); }
        catch (ArgumentNullException) { Expect(Trace().Length == 0, "null use: no native call"); }
    }

    private static string[] SuccessTrace()
    {
        Reset();
        Run("trace");
        return Trace();
    }

    // Every native call fails once, both without its effect and after it.
    private static int CheckEveryCall()
    {
        string[] trace = SuccessTrace();
        int finalize = Array.IndexOf(trace, "finalize"), delete = Array.IndexOf(trace, "delete");
        for (int call = 0; call < trace.Length; call++)
        {
            foreach (int mode in new[] { Before, After })
            {
                string what = trace[call] + " #" + (call + 1) + (mode == Before ? " before" : " after");
                Reset();
                fake_fault(call + 1, mode, Failure);
                MachineKeyTrialReport report = Run(what);
                Expect(!report.Passed, what + ": passed");
                Expect(fake_deletions() == (call <= finalize ? 0 : 1), what + ": deletion only after finalization");
                if (trace[call] == "free") Expect(report.ReleaseFailed, what + ": release");
                else Expect(report.Status == Failure, what + ": first status " + report);
                if (call >= delete && trace[call] != "free")
                    Expect(report.Stage == KeyTrialStage.Delete && report.MayRemain, what + ": unconfirmed deletion " + report);
            }
        }
        return trace.Length;
    }

    // The first failure stays visible when the deletion fails as well.
    private static void CheckTwoFailures()
    {
        Reset();
        Answer("Key Usage", Finished, 3);
        Run("trace of a refused key");
        int delete = Array.IndexOf(Trace(), "delete") + 1;
        Reset();
        Answer("Key Usage", Finished, 3);
        fake_fault(delete, Before, Failure);
        MachineKeyTrialReport report = Run("two failures");
        Expect(report.Stage == KeyTrialStage.Inspect && report.Check == "Key Usage" && report.DeleteStatus == Failure
            && report.MayRemain, "two failures: " + report);
    }

    private static string Sha256(byte[] value)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(value)).Replace("-", "").ToLowerInvariant();
    }

    private static string ServiceSidOf(string name)
    {
        using (SHA1 sha = SHA1.Create())
        {
            byte[] hash = sha.ComputeHash(Encoding.Unicode.GetBytes(name.ToUpperInvariant()));
            string sid = "S-1-5-80";
            for (int i = 0; i < 20; i += 4) sid += "-" + BitConverter.ToUInt32(hash, i);
            return sid;
        }
    }

    private static void CheckTarget()
    {
        // Confirmed on Windows for the operational name; shows that the derivation itself is right.
        Expect(ServiceSidOf(HyperVHostSetupPolicy.ServiceName)
            == "S-1-5-80-2212889291-1644782125-3518091545-1092996091-2566468191", "SID derivation");
        Expect(ServiceSidOf(MachineKeyTrialTarget.ServiceName) == Service, "SID of the trial service");
        Expect(MachineKeyTrialTarget.KeyName != HyperVHostKeyInspection.KeyName, "not the operational key");
    }

    // The product build: its only entry, its native calls, and its refusal of this computer.
    private static void CheckProduct(string path)
    {
        const BindingFlags all = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic
            | BindingFlags.DeclaredOnly;
        Type trial = Assembly.LoadFrom(path).GetType("MachineKeyTrial", true);
        List<string> native = new List<string>(), entries = new List<string>();
        foreach (MethodInfo method in trial.GetMethods(all))
        {
            if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0) native.Add(method.Name);
            else if (method.IsPublic || method.IsAssembly) entries.Add(method.ToString());
        }
        native.Sort(StringComparer.Ordinal);
        Expect(string.Join(" ", native.ToArray()) == "NCryptCreatePersistedKey NCryptDeleteKey NCryptExportKey NCryptFinalizeKey"
            + " NCryptFreeObject NCryptGetProperty NCryptOpenKey NCryptOpenStorageProvider NCryptSetProperty Tbsi_GetDeviceInfo",
            "native calls: " + string.Join(" ", native.ToArray()));
        Expect(entries.Count == 1 && entries[0].Contains(" Run(System.Func`3[System.String,System.Byte[],ServiceKeyVerdict])"),
            "entries: " + string.Join(" ", entries.ToArray()));

        // The verdict type of the product build is not the one compiled here.
        MethodInfo run = trial.GetMethod("Run");
        Type useType = run.GetParameters()[0].ParameterType;
        Delegate use = Expression.Lambda(useType,
            Expression.Throw(Expression.New(typeof(InvalidOperationException)), useType.GetGenericArguments()[2]),
            Expression.Parameter(typeof(string), "fingerprint"), Expression.Parameter(typeof(byte[]), "point")).Compile();
        string report = run.Invoke(null, new object[] { use }).ToString();
        Expect(report.StartsWith("stage=Caller ") && report.Contains("createAttempted=False"), "not on Windows: " + report);
    }

    public static int Main(string[] args)
    {
        CheckTarget();
        CheckProduct(args[0]);
        CheckSuccess();
        CheckRefusedBeforeCreation();
        CheckExistingKey();
        CheckProtection();
        CheckIdentity();
        CheckReopenDenied();
        CheckUse();
        CheckTwoFailures();
        int calls = CheckEveryCall();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed calls=" + calls : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
