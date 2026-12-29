using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

// Drives the public answers through the real P/Invoke declarations against fake-windows.c.
internal static class PreflightChecks
{
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern int fake_open_handles();
    [DllImport("fake")] private static extern int fake_bad_calls();
    [DllImport("fake")] private static extern void fake_key(string path, int status);
    [DllImport("fake")] private static extern void fake_service(int manager, int service);
    [DllImport("fake")] private static extern void fake_flag(int status, int type, int size, int value);
    [DllImport("fake")] private static extern void fake_directory(int ok, string path);
    [DllImport("fake")] private static extern void fake_entry(string name, int error);
    [DllImport("fake")] private static extern void fake_sid(int status, string sid);
    [DllImport("fake")] private static extern void fake_policy(int status);
    [DllImport("fake")] private static extern void fake_right(int deny, int status, string sids, int count);

    private const string Name = "MitomeinHyperVTrial418dc0f1";
    private const string Services = @"HKLM\SYSTEM\CurrentControlSet\Services";
    private const string Profiles = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string AllServices = "S-1-5-80-0", Everyone = "S-1-1-0";
    private const int NoMoreEntries = unchecked((int)0x8000001A), Denied = unchecked((int)0xC0000022);
    private static readonly string Sid = DeriveSid(Name);
    private static int failures;

    // Everything that the read-only part may import.
    private static readonly HashSet<string> Queries = new HashSet<string> {
        "OpenSCManagerW", "OpenServiceW", "CloseServiceHandle", "RegOpenKeyExW", "RegQueryValueExW", "RegCloseKey",
        "LsaOpenPolicy", "LsaEnumerateAccountsWithUserRight", "LsaFreeMemory", "LsaClose", "RtlCreateServiceSid",
        "GetProfilesDirectoryW", "FindFirstFileW", "FindClose",
    };

    private static int Main(string[] args)
    {
        Check("the derivation gives the published TrustedInstaller SID", DeriveSid("TrustedInstaller")
            == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        CheckService();
        CheckProfile();
        CheckLogonRight();
        CheckImports(Assembly.LoadFrom(args[0]));
        Console.WriteLine(failures == 0 ? "all checks passed" : failures + " checks failed");
        return failures == 0 ? 0 : 1;
    }

    private static void CheckService()
    {
        const HostPreflight.ServiceRecord absent = HostPreflight.ServiceRecord.Absent, present = HostPreflight.ServiceRecord.Present,
            pending = HostPreflight.ServiceRecord.DeletePending, unknown = HostPreflight.ServiceRecord.Unknown;
        Action exists = delegate { fake_service(0, 0); fake_key(Services + "\\" + Name, 0); };
        Service("no service and no key", absent, delegate { });
        Service("a service", present, exists);
        Service("a service with the delete flag", pending, exists + delegate { fake_flag(0, 4, 4, 1); });
        Service("a delete flag of zero", present, exists + delegate { fake_flag(0, 4, 4, 0); });
        Service("a delete flag of another type", present, exists + delegate { fake_flag(0, 1, 4, 1); });
        Service("an unreadable delete flag", present, exists + delegate { fake_flag(5, 4, 4, 1); });
        Service("SCM reports the pending deletion", pending, delegate { fake_service(0, 1072); });
        Service("a key without a service", present, delegate { fake_key(Services + "\\" + Name, 0); });
        Service("an unreadable key without a service", unknown, delegate { fake_key(Services + "\\" + Name, 5); });
        Service("a key that is being deleted", unknown, delegate { fake_key(Services + "\\" + Name, 1018); });
        Service("the services key is missing", unknown, delegate { fake_key(Services, 2); });
        foreach (int error in new[] { 5, 6, 123, 1115 })
        {
            int code = error;
            Service("SCM refuses the service with " + code, unknown, delegate { fake_service(0, code); });
            Service("SCM cannot be opened: " + code, unknown, delegate { fake_service(code, 1060); });
        }
        // Not to be confused with a missing service.
        Service("SCM itself answers 1060", unknown, delegate { fake_service(1060, 1060); });
    }

    private static void Service(string name, HostPreflight.ServiceRecord expected, Action prepare)
    {
        Presence presence = expected == HostPreflight.ServiceRecord.Absent ? Presence.Absent
            : expected == HostPreflight.ServiceRecord.Unknown ? Presence.Unknown : Presence.Present;
        Expect("service: " + name, prepare, delegate {
            return Ask(HostPreflight.ReadServiceRecord) == expected && Ask(HostPreflight.FindService) == presence;
        });
    }

    private static void CheckProfile()
    {
        Profile("nothing", Presence.Absent, delegate { });
        Profile("a directory of someone else", Presence.Absent, delegate { fake_entry("Public", 2); });
        Profile("an entry of another service", Presence.Absent, delegate { fake_key(Profiles + "\\" + DeriveSid("Other"), 0); });
        foreach (string trace in new[] { Profiles + "\\" + Sid, Profiles + "\\" + Sid + ".bak", @"HKU\" + Sid, @"HKU\" + Sid + "_Classes" })
        {
            string path = trace;
            string kind = path.Replace(Sid, "<sid>");
            Profile("only " + kind, Presence.Present, delegate { fake_key(path, 0); });
            Profile("access denied to " + kind, Presence.Unknown, delegate { fake_key(path, 5); });
            Profile("deletion pending for " + kind, Presence.Unknown, delegate { fake_key(path, 1018); });
            Profile("another trace beside unreadable " + kind, Presence.Present, delegate { fake_key(path, 5); fake_entry(Name, 2); });
        }
        Profile("only the directory", Presence.Present, delegate { fake_entry(Name, 2); });
        Profile("only a suffixed directory", Presence.Present, delegate { fake_entry(Name + ".NT SERVICE.000", 2); });
        foreach (int error in new[] { 0, 3, 5, 18, 21 })
        {
            int code = error;
            Profile("the directory search ends with " + code, Presence.Unknown, delegate { fake_entry("", code); });
        }
        Profile("the profile list is missing", Presence.Unknown, delegate { fake_key(Profiles, 2); });
        Profile("the profiles directory is unknown", Presence.Unknown, delegate { fake_directory(0, @"C:\Users"); });
        foreach (string path in new[] { "", @"C:\", @"Users", @"\\server\Users", @"%SystemDrive%\Users", @"C:\Us*rs" })
        {
            string root = path;
            Profile("the profiles directory is '" + root + "'", Presence.Unknown, delegate { fake_directory(1, root); });
        }
        Profile("Windows derives another SID", Presence.Unknown, delegate { fake_sid(0, DeriveSid("Other")); });
        Profile("Windows derives no SID", Presence.Unknown, delegate { fake_sid(Denied, Sid); });
    }

    private static void Profile(string name, Presence expected, Action prepare)
    {
        Expect("profile: " + name, prepare, delegate { return Ask(HostPreflight.FindProfile) == expected; });
    }

    private static void CheckLogonRight()
    {
        Right("the default holders", true, new[] { AllServices, "S-1-5-20" }, new string[0],
            delegate { fake_right(0, 0, AllServices + " S-1-5-20", -1); });
        Right("without ALL SERVICES", false, new[] { "S-1-5-20" }, new string[0], delegate { fake_right(0, 0, "S-1-5-20", -1); });
        Right("nobody", false, new string[0], new string[0], delegate { });
        Right("granted and denied", false, new[] { AllServices }, new[] { Everyone },
            delegate { fake_right(0, 0, AllServices, -1); fake_right(1, 0, Everyone, -1); });
        Right("only denied", false, new string[0], new[] { AllServices }, delegate { fake_right(1, 0, AllServices, -1); });

        foreach (int side in new[] { 0, 1 })
        {
            int deny = side;
            string kind = deny == 1 ? "deny" : "allow";
            Action other = delegate { fake_right(0, 0, AllServices, -1); };
            Unreadable(kind + ": access denied", other + delegate { fake_right(deny, Denied, "", -1); });
            Unreadable(kind + ": the right is unknown", other + delegate { fake_right(deny, unchecked((int)0xC0000060), "", -1); });
            Unreadable(kind + ": the name is not found", other + delegate { fake_right(deny, unchecked((int)0xC0000034), "", -1); });
            Unreadable(kind + ": a partial list", other + delegate { fake_right(deny, 0x105, AllServices, -1); });
            Unreadable(kind + ": success without a list", other + delegate { fake_right(deny, 0, "", -1); });
            Unreadable(kind + ": a count without a list", other + delegate { fake_right(deny, 0, "", 1); });
            Unreadable(kind + ": a list without a count", other + delegate { fake_right(deny, 0, AllServices, 0); });
            Unreadable(kind + ": an implausible count", other + delegate { fake_right(deny, 0, AllServices, int.MaxValue); });
            Unreadable(kind + ": a missing SID", other + delegate { fake_right(deny, 0, AllServices + " null", -1); });
        }
        Unreadable("the policy cannot be opened", delegate { fake_policy(Denied); });
    }

    private static void Right(string name, bool accepted, string[] granted, string[] denied, Action prepare)
    {
        Expect("logon right: " + name, prepare, delegate {
            LogonRightFacts facts = HostPreflight.ReadLogonRight();
            return new HashSet<string>(granted).SetEquals(facts.Granted) && new HashSet<string>(denied).SetEquals(facts.Denied)
                && Accepts(facts) == accepted;
        });
    }

    private static bool Accepts(LogonRightFacts facts)
    {
        try { TrialPolicy.RequireLogonRight(facts); return true; }
        catch (InvalidOperationException) { return false; }
    }

    private static void Unreadable(string name, Action prepare)
    {
        Expect("logon right: " + name, prepare, delegate {
            try { HostPreflight.ReadLogonRight(); return false; }
            catch (InvalidOperationException) { return true; }
        });
    }

    private static void CheckImports(Assembly built)
    {
        bool onlyQueries = true;
        HashSet<string> seen = new HashSet<string>();
        const BindingFlags all = BindingFlags.Static | BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        foreach (Type type in built.GetTypes())
            foreach (MethodInfo method in type.GetMethods(all))
            {
                if ((method.Attributes & MethodAttributes.PinvokeImpl) == 0) continue;
                DllImportAttribute import = (DllImportAttribute)Attribute.GetCustomAttribute(method, typeof(DllImportAttribute));
                seen.Add(import.EntryPoint);
                onlyQueries &= Queries.Contains(import.EntryPoint);
            }
        Check("the library imports only queries", onlyQueries && seen.Count > 0);
        Check("the library has no entry point", built.EntryPoint == null);
    }

    // The trial treats an exception as Unknown, which is 0 in both enumerations.
    private static T Ask<T>(Func<T> question)
    {
        try { return question(); }
        catch (InvalidOperationException) { return default(T); }
    }

    // Every case must also release what it opened and stay within the read-only access masks.
    private static void Expect(string name, Action prepare, Func<bool> holds)
    {
        fake_reset();
        fake_key(Services, 0);
        fake_key(Profiles, 0);
        fake_sid(0, Sid);
        prepare();
        bool passed;
        try { passed = holds(); }
        catch (Exception error) { Console.WriteLine(error.GetType().Name + ": " + error.Message); passed = false; }
        Check(name, passed && fake_open_handles() == 0 && fake_bad_calls() == 0);
    }

    private static void Check(string name, bool passed)
    {
        Console.WriteLine((passed ? "ok   " : "FAIL ") + name);
        if (!passed) failures++;
    }

    private static string DeriveSid(string service)
    {
        using (SHA1 sha = SHA1.Create())
        {
            byte[] hash = sha.ComputeHash(Encoding.Unicode.GetBytes(service.ToUpperInvariant()));
            string sid = "S-1-5-80";
            for (int i = 0; i < 5; i++) sid += "-" + BitConverter.ToUInt32(hash, i * 4);
            return sid;
        }
    }
}
