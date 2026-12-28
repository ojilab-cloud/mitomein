using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

// Offline checks of the real P/Invoke path against fake-logon.c. Every value is invented.
internal static class OwnLogonChecks
{
    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern void fake_answer(int reading, int slot, byte[] data, int length, int pointer, int ok);
    [DllImport("fake")] private static extern void fake_token(int reading, int slot, int sizeError, int readError, int written);
    [DllImport("fake")] private static extern void fake_open(int ok);
    [DllImport("fake")] private static extern int fake_leaks();

    private static int failures;

    // What one reading returns. The defaults describe a healthy interactive logon.
    private sealed class Answers
    {
        public string Sid = "S-1-5-21-1-2-3-1001", LogonSid = "S-1-5-5-7-8";
        public int Elevation = 0, TokenSession = 2, Groups = 1, GroupFlags = unchecked((int)0xc0000007);
        public long Luid = 22, UserPointer = 16, LogonPointer = 24;
        public int Level = 1, Session = 2, State = 0, Flags = 1;
        public string User = "person", Domain = "machine";
        public long LogonTime = 100, Now = 200;
        public int Use = 1, NameLength = 6, DomainLength = 7;
        public string Name = "Person", Authority = "MACHINE";
        public readonly HashSet<int> Failed = new HashSet<int>();
        public readonly Dictionary<int, int> Lengths = new Dictionary<int, int>();

        public int Quirky, SizeError = 122, ReadError = 0, Written = -1; // Quirky: the item they apply to.
        public byte SidRevision = 1, SidParts = 0; // Zero keeps the real count.

        private void Put(int reading, int slot, byte[] data, int pointer)
        {
            int length = Lengths.ContainsKey(slot) ? Lengths[slot] : data.Length;
            Array.Resize(ref data, Math.Max(length, data.Length));
            fake_answer(reading, slot, data, length, pointer, Failed.Contains(slot) ? 0 : 1);
        }

        private static byte[] Join(params byte[][] parts)
        {
            List<byte> all = new List<byte>();
            foreach (byte[] part in parts) all.AddRange(part);
            return all.ToArray();
        }

        private static byte[] I(int value) { return BitConverter.GetBytes(value); }
        private static byte[] L(long value) { return BitConverter.GetBytes(value); }
        private byte[] S(string value)
        {
            SecurityIdentifier sid = new SecurityIdentifier(value);
            byte[] bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            bytes[0] = SidRevision;
            if (SidParts != 0) bytes[1] = SidParts;
            return bytes;
        }

        private static byte[] W(string value, int capacity)
        {
            byte[] field = new byte[capacity * 2];
            Encoding.Unicode.GetBytes(value, 0, value.Length, field, 0);
            return field;
        }

        public void Install(int reading)
        {
            Put(reading, 20, I(Elevation), -1);
            Put(reading, 12, I(TokenSession), -1);
            Put(reading, 1, Join(L(UserPointer), L(0), S(Sid)), 0);
            Put(reading, 10, Join(L(99), L(Luid), new byte[40]), -1);
            Put(reading, 28, Join(I(Groups), I(0), L(LogonPointer), I(GroupFlags), I(0), S(LogonSid)), 8);
            Put(reading, 30, Join(I(Level), I(0), I(Session), I(State), I(Flags), W("station", 33), W(User, 21), W(Domain, 18),
                new byte[4], L(LogonTime), new byte[24], L(Now)), -1);
            Put(reading, 31, Join(I(Use), I(NameLength), I(DomainLength), W(Name, 256), W(Authority, 256)), -1);
            if (Quirky != 0) fake_token(reading, Quirky, SizeError, ReadError, Written);
        }
    }

    private static void Expect(string name, string expected, string actual)
    {
        bool ok = expected == actual;
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    private static string Read(Action<Answers> first, Action<Answers> second, out WindowsLogon logon)
    {
        fake_reset();
        Answers a = new Answers(), b = new Answers();
        first(a);
        second(b);
        a.Install(0);
        b.Install(1);
        LogonRefusal refusal = OwnLogon.TryRead(out logon);
        return refusal + ((logon != null) == (refusal == LogonRefusal.None) ? "" : " inconsistent") + " " + fake_leaks();
    }

    private static void Case(string name, LogonRefusal expected, Action<Answers> change)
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
            Case("token class " + kind + " answers with another length", LogonRefusal.Token, a => { a.Quirky = slot; a.Written = 3; });
        }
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

    private static void Fault(TokenItem item, TokenFault expected, Action<Answers> change, bool oversized = false)
    {
        fake_reset();
        Answers a = new Answers();
        change(a);
        // Neither a session nor an account answer is needed to locate a token problem.
        a.Failed.Add(30);
        a.Failed.Add(31);
        a.Install(0);
        Expect(item + (oversized ? " oversized " : " ") + expected, expected + " 0", OwnLogon.CheckToken(item, oversized) + " " + fake_leaks());
    }

    private static void CheckFaults()
    {
        foreach (TokenItem each in Enum.GetValues(typeof(TokenItem)))
        {
            TokenItem item = each;
            int slot = (int)item;
            bool sid = item == TokenItem.User || item == TokenItem.LogonSid;
            Fault(item, TokenFault.None, delegate { });
            Fault(item, sid ? TokenFault.None : TokenFault.ReadBadLength, delegate { }, true);
            foreach (KeyValuePair<int, TokenFault> error in new Dictionary<int, TokenFault> { { 5, TokenFault.ReadDenied },
                { 24, TokenFault.ReadBadLength }, { 122, TokenFault.ReadTooSmall }, { 87, TokenFault.ReadOther } })
            {
                int code = error.Key;
                Fault(item, error.Value, a => { a.Quirky = slot; a.ReadError = code; });
            }
            foreach (int written in new[] { 0, 3, 5, 57, 70000 })
            {
                int length = written;
                Fault(item, TokenFault.Written, a => { a.Quirky = slot; a.Written = length; });
            }
            fake_reset();
            fake_open(0);
            Expect(item + " Open", "Open 0", OwnLogon.CheckToken(item, false) + " " + fake_leaks());
            if (!sid) continue;

            int minimum = item == TokenItem.User ? 16 : 24;
            Fault(item, TokenFault.SizeQuery, a => { a.Quirky = slot; a.SizeError = 0; });
            Fault(item, TokenFault.SizeQuery, a => { a.Quirky = slot; a.SizeError = 5; });
            Fault(item, TokenFault.SizeRange, a => a.Lengths[slot] = minimum - 1);
            Fault(item, TokenFault.SizeRange, a => a.Lengths[slot] = 65537);
            foreach (long low in new long[] { long.MinValue / 2, -8, 0, minimum - 1 })
            {
                long offset = low;
                Fault(item, TokenFault.PointerLow, a => a.UserPointer = a.LogonPointer = offset);
            }
            foreach (long high in new long[] { minimum + 28, 1 << 20 })
            {
                long offset = high;
                Fault(item, TokenFault.PointerHigh, a => a.UserPointer = a.LogonPointer = offset);
            }
            Fault(item, TokenFault.SidLength, a => a.SidParts = 15);
            Fault(item, TokenFault.SidForm, a => a.SidParts = 16);
            Fault(item, TokenFault.SidForm, a => a.SidRevision = 2);
        }
        Fault(TokenItem.LogonSid, TokenFault.Count, a => a.Groups = 0);
        Fault(TokenItem.LogonSid, TokenFault.Count, a => a.Groups = 2);
        Fault(TokenItem.LogonSid, TokenFault.Attributes, a => a.GroupFlags = 7);
        Fault(TokenItem.LogonSid, TokenFault.Attributes, a => a.GroupFlags = 0x40000007);
        Fault(TokenItem.LogonSid, TokenFault.SidForm, a => a.LogonSid = "S-1-5-6-7-8");
        Fault(TokenItem.LogonSid, TokenFault.SidForm, a => a.LogonSid = "S-1-5-5-7");

        // One failing item does not hide the others.
        fake_reset();
        new Answers { Quirky = 1, ReadError = 5 }.Install(0);
        new Answers { Quirky = 1, ReadError = 5 }.Install(1);
        Expect("trial report", "tokenElevation=ok oversized=ReadBadLength|tokenSession=ok oversized=ReadBadLength|"
            + "tokenUser=ReadDenied oversized=ReadDenied|tokenStatistics=ok oversized=ReadBadLength|tokenLogonSid=ok oversized=ok",
            string.Join("|", OwnLogonProbe.DescribeToken()));
    }

    private static void CheckChanges()
    {
        Dictionary<string, Action<Answers>> changes = new Dictionary<string, Action<Answers>> {
            { "person", a => a.Sid = "S-1-5-21-1-2-3-1002" }, { "session", a => { a.TokenSession = 3; a.Session = 3; } },
            { "logon SID", a => a.LogonSid = "S-1-5-5-7-9" }, { "authentication ID", a => a.Luid++ },
            { "logon time", a => a.LogonTime++ }, { "lock state", a => a.Flags = 0 },
        };
        foreach (KeyValuePair<string, Action<Answers>> change in changes)
        {
            WindowsLogon logon;
            Expect(change.Key + " changes between readings", "Changed 0", Read(delegate { }, change.Value, out logon));
        }
    }

    // A parameter that names a process, session or person must change this list on purpose.
    private static void CheckSurface()
    {
        List<string> entries = new List<string>(), imports = new List<string>();
        foreach (MethodInfo m in typeof(OwnLogon).GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic
            | BindingFlags.DeclaredOnly))
        {
            if ((m.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(m.Name);
            if (!m.IsPrivate) entries.Add(m.Name + "(" + string.Join(",", Array.ConvertAll(m.GetParameters(), p => p.ParameterType.Name)) + ")");
        }
        imports.Sort(StringComparer.Ordinal);
        entries.Sort(StringComparer.Ordinal);
        Expect("entry points", "CheckToken(TokenItem,Boolean) TryRead(WindowsLogon&)", string.Join(" ", entries));
        Expect("native imports", "CloseHandle GetCurrentProcess GetTokenInformation LookupAccountSidW OpenProcessToken "
            + "WTSFreeMemory WTSQuerySessionInformationW", string.Join(" ", imports));
    }

    public static int Main()
    {
        CheckReading();
        CheckFaults();
        CheckChanges();
        CheckSurface();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
