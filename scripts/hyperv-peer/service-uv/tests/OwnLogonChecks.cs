using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;

// Offline checks of the real P/Invoke path against fake-logon.c. Every value is invented.
internal static class OwnLogonChecks
{
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_open(int ok);
    [DllImport("fake")] private static extern void fake_console(int session);
    [DllImport("fake")] private static extern int fake_leaks();

    private static int failures;

    private static void Expect(string name, string expected, string actual)
    {
        bool ok = expected == actual;
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    private static string Read(Action<LogonAnswers> first, Action<LogonAnswers> second, out WindowsLogon logon)
    {
        fake_reset();
        LogonAnswers a = new LogonAnswers(), b = new LogonAnswers();
        first(a);
        second(b);
        a.Install(0);
        b.Install(1);
        LogonRefusal refusal = OwnLogon.TryRead(out logon);
        return refusal + ((logon != null) == (refusal == LogonRefusal.None) ? "" : " inconsistent") + " " + fake_leaks();
    }

    private static void Case(string name, LogonRefusal expected, Action<LogonAnswers> change)
    {
        WindowsLogon logon;
        Expect(name, expected + " 0", Read(change, change, out logon));
        // The second reading must meet the same conditions as the first.
        if (expected != LogonRefusal.None)
            Expect(name + " in the second reading", expected + " 0", Read(delegate { }, change, out logon));
    }

    private static void CheckReading()
    {
        WindowsLogon logon;
        Expect("own logon", "None 0", Read(delegate { }, delegate { }, out logon));
        Expect("values come from the right fields", "S-1-5-21-1-2-3-1001 2 34359738375 22 100 0 True", logon.Human + " " + logon.SessionId
            + " " + logon.LogonSid + " " + logon.AuthenticationId + " " + logon.LogonTime + " " + logon.ConnectState + " " + logon.IsUnlocked);
        Expect("locked is still this logon", "None 0", Read(a => a.Flags = 0, a => a.Flags = 0, out logon));
        Expect("locked is reported", "False", logon.IsUnlocked.ToString());
        fake_reset();
        fake_open(0);
        Expect("token cannot be opened", "Token 0", OwnLogon.TryRead(out logon) + " " + fake_leaks());

        foreach (int kind in new[] { 1, 10, 12, 20, 28 })
        {
            int slot = kind;
            Case("token class " + kind + " fails", LogonRefusal.Token, a => a.Failed.Add(slot));
            Case("token class " + kind + " is short", LogonRefusal.Token, a => a.Lengths[slot] = 3);
            foreach (int written in new[] { 3, 5, 57, 70000 })
            {
                int length = written;
                Case("token class " + kind + " answers with length " + written, LogonRefusal.Token, a => { a.Quirky = slot; a.Written = length; });
            }
        }
        foreach (int each in new[] { 1, 28 })
        {
            int slot = each, minimum = slot == 1 ? 16 : 24;
            foreach (int error in new[] { 0, 5 })
            {
                int code = error;
                Case("length query of class " + slot + " ends with " + error, LogonRefusal.Token, a => { a.Quirky = slot; a.SizeError = code; });
            }
            foreach (int size in new[] { minimum - 1, 65537 })
            {
                int length = size;
                Case("length " + size + " of class " + slot, LogonRefusal.Token, a => a.Lengths[slot] = length);
            }
        }
        Case("SID of another revision", LogonRefusal.Token, a => a.SidRevision = 2);
        Case("SID count beyond the answer", LogonRefusal.Token, a => a.SidParts = 15);
        Case("SID count beyond the format", LogonRefusal.Token, a => { a.SidParts = 16; a.Lengths[1] = 200; });
        Case("attributes that look like a SID", LogonRefusal.Token, a => { a.UserPointer = 8; a.UserAttributes = 0x101; });
        Case("elevated", LogonRefusal.Elevated, a => a.Elevation = 1);
        Case("service session", LogonRefusal.Session, a => { a.TokenSession = 0; a.Session = 0; });
        foreach (long pointer in new long[] { -8, 0, 40, 1 << 20 })
        {
            long p = pointer;
            Case("user SID at " + pointer, LogonRefusal.Token, a => a.UserPointer = p);
            Case("logon SID at " + pointer, LogonRefusal.Token, a => a.LogonPointer = p);
        }
        Case("user SID is cut off", LogonRefusal.Token, a => a.Lengths[1] = 43);
        Case("no logon SID", LogonRefusal.Token, a => a.Groups = 0);
        Case("two logon SIDs", LogonRefusal.Token, a => a.Groups = 2);
        Case("group is not a logon SID", LogonRefusal.Token, a => a.GroupFlags = 7);
        Case("group has half of the logon flag", LogonRefusal.Token, a => a.GroupFlags = 0x40000007);
        Case("other SID of the same length", LogonRefusal.Token, a => a.LogonSid = "S-1-5-6-7-8");
        Case("other SID with the same prefix", LogonRefusal.Token, a => a.LogonSid = "S-1-5-5-7");
        Case("zero logon SID", LogonRefusal.State, a => a.LogonSid = "S-1-5-5-0-0");
        Case("zero authentication ID", LogonRefusal.State, a => a.Luid = 0);

        Case("session query fails", LogonRefusal.Session, a => a.Failed.Add(30));
        Case("session query returns nothing", LogonRefusal.Session, a => a.Lengths[30] = 0);
        Case("session data is short", LogonRefusal.Session, a => a.Lengths[30] = 207);
        Case("unknown session level", LogonRefusal.Session, a => a.Level = 2);
        Case("token and session disagree", LogonRefusal.Session, a => a.Session = 3);
        Case("disconnected", LogonRefusal.State, a => a.State = 4);
        Case("unknown lock state", LogonRefusal.State, a => a.Flags = -1);
        Case("no logon time", LogonRefusal.State, a => a.LogonTime = 0);
        Case("logon in the future", LogonRefusal.State, a => a.Now = 99);

        Case("started as another person", LogonRefusal.Subject, a => a.User = "other");
        Case("same name in another domain", LogonRefusal.Subject, a => a.Domain = "other");
        Case("no session person", LogonRefusal.Subject, a => a.User = "");
        Case("no session domain", LogonRefusal.Subject, a => a.Domain = "");
        Case("person unknown to Windows", LogonRefusal.Subject, a => a.Failed.Add(31));
        Case("not a user account", LogonRefusal.Subject, a => a.Use = 2);
        Case("account name length out of range", LogonRefusal.Subject, a => a.NameLength = 256);
        Case("name fills the field", LogonRefusal.Subject, a => {
            a.User = a.Name = new string('a', 21); a.NameLength = 21; });
    }

    private static void CheckChanges()
    {
        Dictionary<string, Action<LogonAnswers>> changes = new Dictionary<string, Action<LogonAnswers>> {
            { "person", a => a.Sid = "S-1-5-21-1-2-3-1002" }, { "session", a => { a.TokenSession = 3; a.Session = 3; } },
            { "logon SID", a => a.LogonSid = "S-1-5-5-7-9" }, { "authentication ID", a => a.Luid++ },
            { "logon time", a => a.LogonTime++ }, { "lock state", a => a.Flags = 0 },
        };
        foreach (KeyValuePair<string, Action<LogonAnswers>> change in changes)
        {
            WindowsLogon logon;
            Expect(change.Key + " changes between readings", "Changed 0", Read(delegate { }, change.Value, out logon));
        }
    }

    private static void ConsoleCase(string name, string expected, int session, int open, Action<LogonAnswers> change)
    {
        fake_reset();
        fake_console(session);
        fake_open(open);
        LogonAnswers answers = new LogonAnswers();
        change(answers);
        answers.Install(0);
        WindowsLogon logon;
        LogonRefusal refusal = ConsoleLogon.TryRead(out logon);
        Expect(name, expected, refusal + " " + (logon == null ? "none" : logon.Human + " " + logon.SessionId) + " " + fake_leaks());
    }

    private static void CheckConsole()
    {
        ConsoleCase("console logon", "None S-1-5-21-1-2-3-1001 2 0", 2, 1, a => { });
        ConsoleCase("no console session", "Session none 0", -1, 1, a => { });
        ConsoleCase("console token refused", "Token none 0", 2, 0, a => { });
        ConsoleCase("console token of another session", "Session none 0", 2, 1, a => a.TokenSession = 3);
    }

    // A parameter that names a process, session or person must change this list on purpose.
    private static void CheckSurface()
    {
        List<string> entries = new List<string>(), imports = new List<string>();
        const BindingFlags Declared = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
        foreach (Type type in new[] { typeof(OwnLogon), typeof(LogonToken) })
            foreach (MethodInfo m in type.GetMethods(Declared))
                if ((m.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(m.Name);
        foreach (MethodInfo m in typeof(OwnLogon).GetMethods(Declared))
        {
            if (!m.IsPrivate) entries.Add(m.Name + "(" + string.Join(",", Array.ConvertAll(m.GetParameters(), p => p.ParameterType.Name)) + ")");
        }
        imports.Sort(StringComparer.Ordinal);
        Expect("entry points", "TryRead(WindowsLogon&)", string.Join(" ", entries));
        Expect("native imports", "CloseHandle GetCurrentProcess GetTokenInformation LookupAccountSidW OpenProcessToken "
            + "WTSFreeMemory WTSQuerySessionInformationW", string.Join(" ", imports));
    }

    public static int Main()
    {
        CheckReading();
        CheckChanges();
        CheckConsole();
        CheckSurface();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
