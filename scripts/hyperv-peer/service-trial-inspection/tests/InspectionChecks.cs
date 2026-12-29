using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

// Offline checks over invented SCM answers. Never evidence about Windows or a real service.
internal static class InspectionChecks
{
    private const string Program = @"C:\Program Files\Mitomein Trial\ServiceHost.exe";
    private const string Name = "MitomeinHyperVHostEvidence";
    private const string Defaults = "(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
    private const int Config = 0, Status = 100, Security = 101;
    private static readonly int[] Slots = { Config, 2, 3, 4, 5, 6, 8, 12, Status, Security };
    private static int failures;

    [DllImport("fake")] private static extern void fake_reset();
    [DllImport("fake")] private static extern int fake_unexpected();
    [DllImport("fake")] private static extern void fake_answer(int slot, byte[] data, int stored, int length, int pointers,
        int sizeError, int readError, int raw);

    private sealed class Borrowed : SafeHandle
    {
        public bool Released;
        public Borrowed(long value) : base(IntPtr.Zero, true) { SetHandle(new IntPtr(value)); }
        public override bool IsInvalid { get { return handle == IntPtr.Zero; } }
        protected override bool ReleaseHandle() { Released = true; return true; }
    }

    private sealed class Answers
    {
        public int Type = 0x10, Start = 4, ErrorControl = 1, Tag = 0;
        public string Path = "\"" + Program + "\"", Group = "", Dependencies = "\0", Account = @"NT SERVICE\" + Name, Display = Name;
        public int Reset = 0, Actions = 0, NonCrash = 0, Delayed = 0, Triggers = 0, Sid = 1, Protection = 0;
        public string Reboot = null, Command = null, Privileges = "SeChangeNotifyPrivilege\0";
        public string Sddl = "O:SYD:" + Defaults;
        public int[] State = { 0x10, 1, 0, 1077, 0, 0, 0, 0, 0 };
        public bool NoEntries = false, Conditional = false; // Mono cannot parse either from text.
        // What is wrong with one answer, if anything.
        public int Odd = -1, SizeError = 122, ReadError = 0, Raw = 0, Length = -1;
        public Func<byte[], byte[]> Alter = bytes => bytes;

        private static byte[] Struct(int header, IDictionary<int, int> numbers, IDictionary<int, string> texts)
        {
            List<byte> bytes = new List<byte>(new byte[header]);
            foreach (KeyValuePair<int, string> text in texts)
            {
                if (text.Value == null) continue;
                BitConverter.GetBytes((long)bytes.Count).CopyTo(Patch(bytes, text.Key), 0);
                bytes.AddRange(Encoding.Unicode.GetBytes(text.Value + "\0"));
            }
            byte[] result = bytes.ToArray();
            foreach (KeyValuePair<int, long> pointer in patches) BitConverter.GetBytes(pointer.Value).CopyTo(result, pointer.Key);
            patches.Clear();
            foreach (KeyValuePair<int, int> number in numbers) BitConverter.GetBytes(number.Value).CopyTo(result, number.Key);
            return result;
        }

        private static readonly Dictionary<int, long> patches = new Dictionary<int, long>();
        private static byte[] Patch(List<byte> bytes, int field) { patches[field] = bytes.Count; return new byte[8]; }

        private static byte[] Numbers(params int[] values)
        {
            byte[] bytes = new byte[values.Length * 4];
            Buffer.BlockCopy(values, 0, bytes, 0, bytes.Length);
            return bytes;
        }

        private void Put(int slot, byte[] data, int pointers = 0)
        {
            bool odd = slot == Odd;
            if (odd) data = Alter(data);
            fake_answer(slot, data, data.Length, odd && Length >= 0 ? Length : data.Length, pointers,
                odd ? SizeError : 122, odd ? ReadError : 0, odd ? Raw : 0);
        }

        public void Install()
        {
            fake_reset();
            Put(Config, Struct(64, new Dictionary<int, int> { { 0, Type }, { 4, Start }, { 8, ErrorControl }, { 32, Tag } },
                new Dictionary<int, string> { { 16, Path }, { 24, Group }, { 40, Dependencies }, { 48, Account }, { 56, Display } }), 0xEC);
            Put(2, Struct(40, new Dictionary<int, int> { { 0, Reset }, { 24, Actions } },
                new Dictionary<int, string> { { 8, Reboot }, { 16, Command } }), 6);
            Put(3, Numbers(Delayed));
            Put(4, Numbers(NonCrash));
            Put(5, Numbers(Sid));
            Put(6, Struct(8, new Dictionary<int, int>(), new Dictionary<int, string> { { 0, Privileges } }), 1);
            Put(8, Numbers(Triggers, 0, 0, 0, 0, 0));
            Put(12, Numbers(Protection));
            Put(Status, Numbers(State));
            RawSecurityDescriptor security = new RawSecurityDescriptor(Sddl);
            if (NoEntries) security.DiscretionaryAcl = new RawAcl(GenericAcl.AclRevision, 0);
            if (Conditional) security.DiscretionaryAcl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, 0x4,
                new SecurityIdentifier("S-1-5-4"), true, new byte[4]));
            byte[] descriptor = new byte[security.BinaryLength];
            security.GetBinaryForm(descriptor, 0);
            Put(Security, descriptor);
        }
    }

    private static void Expect(string name, string expected, string actual)
    {
        bool ok = expected == actual;
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    private static string Inspect(SafeHandle handle, string program, ServiceTrialStage stage)
    {
        ServiceTrialVerdict verdict = ServiceTrialPolicy.Inspect(handle, program, stage);
        return verdict.Refused + (verdict.Unreadable ? " unreadable" : "") + (verdict.Matches != (verdict.Refused == ServiceTrialItem.None) ? " inconsistent" : "");
    }

    private static void Case(string name, string expected, Action<Answers> change, ServiceTrialStage stage = ServiceTrialStage.Disabled)
    {
        Answers answers = new Answers();
        change(answers);
        answers.Install();
        Borrowed handle = new Borrowed(0x5a5a);
        string actual = Inspect(handle, Program, stage);
        if (handle.IsClosed || handle.Released) actual += " closed the handle";
        if (fake_unexpected() != 0) actual += " unexpected call";
        Expect(name, expected, actual);
        handle.Dispose();
    }

    private static void CheckPolicy()
    {
        Case("disabled stage", "None", a => { });
        Case("manual stage", "None", a => a.Start = 3, ServiceTrialStage.DemandStart);
        Case("manual during the disabled stage", "Start", a => a.Start = 3);
        Case("disabled during the manual stage", "Start", a => { }, ServiceTrialStage.DemandStart);
        Case("removal stage", "None", a => { a.Start = 3; a.State[3] = 0; }, ServiceTrialStage.Removal);
        Case("removal of a service that never ran", "Status", a => a.Start = 3, ServiceTrialStage.Removal);
        Case("removal of a disabled service", "Start", a => a.State[3] = 0, ServiceTrialStage.Removal);
        Case("removal with another descriptor", "Access", a => { a.Start = 3; a.State[3] = 0; a.Sddl += "(A;;LC;;;AU)"; }, ServiceTrialStage.Removal);
        Case("start after a clean run", "Status", a => { a.Start = 3; a.State[3] = 0; }, ServiceTrialStage.DemandStart);
        Case("automatic", "Start", a => a.Start = 2, ServiceTrialStage.DemandStart);
        Case("delayed", "Start", a => a.Delayed = 1);
        foreach (int type in new[] { 0x20, 0x110, 0x50, 0x10 | 0x80 }) { int value = type; Case("type " + type, "Type", a => a.Type = value); }
        Case("error control", "ErrorControl", a => a.ErrorControl = 3);

        foreach (string path in new[] { Program, "\"" + Program + "\" ", "\"" + Program + "\" --test", "\"" + Program.ToLowerInvariant() + "\"",
            "\"" + Program, "\"D" + Program.Substring(1) + "\"", "", null })
        {
            string value = path;
            Case("program " + (path ?? "missing"), "Program", a => a.Path = value);
        }
        foreach (string account in new[] { "LocalSystem", @"NT AUTHORITY\NetworkService", Name, @"NT SERVICE\" + Name + "2", "", null })
        {
            string value = account;
            Case("account " + (account ?? "missing"), "Account", a => a.Account = value);
        }
        Case("removal after an error", "Status", a => { a.Start = 3; a.State[3] = 1066; }, ServiceTrialStage.Removal);
        Case("another display name", "Name", a => a.Display = "Other");
        Case("load order group", "Dependencies", a => a.Group = "Base");
        Case("tag", "Dependencies", a => a.Tag = 1);
        Case("dependency", "Dependencies", a => a.Dependencies = "RpcSs\0");
        Case("no dependency list or group", "None", a => { a.Dependencies = null; a.Group = null; });

        Case("recovery action", "Recovery", a => a.Actions = 1);
        Case("reset period", "Recovery", a => a.Reset = 60);
        Case("recovery command", "Recovery", a => a.Command = "x");
        Case("reboot message", "Recovery", a => a.Reboot = "x");
        Case("empty recovery texts", "None", a => { a.Command = ""; a.Reboot = ""; });
        Case("recovery without a crash", "Recovery", a => a.NonCrash = 1);
        Case("trigger", "Trigger", a => a.Triggers = 1);
        Case("no service SID", "ServiceSid", a => a.Sid = 0);
        Case("restricted service SID", "ServiceSid", a => a.Sid = 3);
        Case("protected process", "Protection", a => a.Protection = 1);

        foreach (string privileges in new[] { null, "", "\0", "SeImpersonatePrivilege\0", "SeChangeNotifyPrivilege\0SeImpersonatePrivilege\0",
            "SeChangeNotifyPrivilege\0SeChangeNotifyPrivilege\0", "sechangenotifyprivilege\0" })
        {
            string value = privileges;
            Case("privileges " + (privileges ?? "missing").Replace('\0', ','), "Privileges", a => a.Privileges = value);
        }

        // Status fields: type, state, controls, exit code, specific code, check point, wait hint, process, flags.
        foreach (int[] each in new[] { new[] { 0, 0x20 }, new[] { 1, 2 }, new[] { 1, 4 }, new[] { 2, 1 }, new[] { 3, 0 }, new[] { 4, 1 }, new[] { 7, 9 }, new[] { 8, 1 } })
        {
            int[] field = each;
            Case("status " + field[0] + "=" + field[1], "Status", a => a.State[field[0]] = field[1]);
            if (field[0] != 3)
                Case("removal status " + field[0] + "=" + field[1], "Status",
                    a => { a.Start = 3; a.State[3] = 0; a.State[field[0]] = field[1]; }, ServiceTrialStage.Removal);
        }
    }

    private static void CheckAccess()
    {
        Case("empty access list", "Access", a => a.NoEntries = true);
        Case("conditional entry", "Access", a => a.Conditional = true);
        Case("administrators as owner", "None", a => a.Sddl = "O:BAD:" + Defaults);
        foreach (string sddl in new[] {
            "D:" + Defaults, "O:IUD:" + Defaults, "O:SY",
            "O:SYD:" + Defaults + "(A;;RP;;;IU)", "O:SYD:" + Defaults + "(A;;WP;;;IU)", "O:SYD:" + Defaults + "(A;;DT;;;SU)",
            "O:SYD:" + Defaults + "(A;;DC;;;IU)", "O:SYD:" + Defaults + "(A;;SD;;;IU)", "O:SYD:" + Defaults + "(A;;WD;;;IU)",
            "O:SYD:" + Defaults + "(A;;WO;;;IU)", "O:SYD:" + Defaults + "(A;;GA;;;IU)", "O:SYD:" + Defaults + "(A;;GA;;;BA)",
            "O:SYD:" + Defaults + "(A;;LC;;;WD)", "O:SYD:" + Defaults + "(A;;LC;;;AU)", "O:SYD:" + Defaults + "(A;;LC;;;BU)",
            "O:SYD:" + Defaults + "(A;;LC;;;S-1-5-80-1-2-3-4-5)", "O:SYD:(D;;RP;;;IU)" + Defaults, "O:SYD:(D;;LC;;;IU)" + Defaults, "O:SYD:" + Defaults + "(A;CI;LC;;;IU)",
        })
        {
            string value = sddl;
            Case("access " + sddl.Replace(Defaults, "..."), "Access", a => a.Sddl = value);
        }
    }

    private static void CheckReading()
    {
        Dictionary<int, string> items = new Dictionary<int, string> { { Config, "Type" }, { 2, "Recovery" }, { 3, "Start" }, { 4, "Recovery" },
            { 5, "ServiceSid" }, { 6, "Privileges" }, { 8, "Trigger" }, { 12, "Protection" }, { Status, "Status" }, { Security, "Access" } };
        foreach (int each in Slots)
        {
            int slot = each;
            string expected = items[slot] + " unreadable";
            Case("length of " + slot + " denied", expected, a => { a.Odd = slot; a.SizeError = 5; });
            Case("length of " + slot + " without an answer", expected, a => { a.Odd = slot; a.SizeError = 0; });
            Case("reading " + slot + " denied", expected, a => { a.Odd = slot; a.ReadError = 5; });
            Case("reading " + slot + " grew", expected, a => { a.Odd = slot; a.ReadError = 122; });
            Case("empty answer " + slot, expected, a => { a.Odd = slot; a.Length = 0; });
            Case("short answer " + slot, expected, a => { a.Odd = slot; a.Length = 3; });
            Case("oversized answer " + slot, expected, a => { a.Odd = slot; a.Length = slot == Security ? 65537 : 8193; });
        }
        // Pointers before the texts, outside the answer, or not relative to it.
        foreach (int field in new[] { 16, 24, 40, 48, 56 })
            foreach (long offset in new long[] { -8, 8, 62, 1 << 20, (1L << 32) + 64, long.MinValue / 2 })
            {
                int at = field;
                long value = offset;
                Case("pointer " + field + " at " + offset, "Type unreadable", a => { a.Odd = Config;
                    a.Alter = bytes => { BitConverter.GetBytes(value).CopyTo(bytes, at); return bytes; }; });
            }
        Case("small number as a pointer", "Privileges unreadable", a => { a.Odd = 6; a.Raw = 1; });
        Func<byte[], byte[]> cut = bytes => { Array.Resize(ref bytes, bytes.Length - 2); return bytes; };
        Case("text without an end", "Type unreadable", a => { a.Odd = Config; a.Alter = cut; });
        Case("list without an end", "Privileges unreadable", a => { a.Odd = 6; a.Alter = cut; });
        Case("cut descriptor", "Access unreadable", a => { a.Odd = Security; a.Alter = cut; });
    }

    private static void CheckArguments()
    {
        new Answers().Install();
        Expect("no handle", "Handle unreadable", Inspect(null, Program, ServiceTrialStage.Disabled));
        Expect("empty handle", "Handle unreadable", Inspect(new Borrowed(0), Program, ServiceTrialStage.Disabled));
        Borrowed closed = new Borrowed(0x5a5a);
        closed.Dispose();
        Expect("closed handle", "Handle unreadable", Inspect(closed, Program, ServiceTrialStage.Disabled));
        Expect("unknown stage", "Expectation", Inspect(new Borrowed(0x5a5a), Program, (ServiceTrialStage)3));
        foreach (string path in new[] { null, "", "ServiceHost.exe", @"\\server\share\a.exe", @"\\?\C:\a\b.exe", @"C:a.exe", @"C:\a\..\b.exe", @"C:\a\.\b.exe",
            @"C:\a.\b.exe", @"C:\a \b.exe", @"C:\a\\b.exe", "C:/a/b.exe", "\"C:\\a\\b.exe\"", @"C:\a\b.exe --x", @"C:\a\b.exe:x.exe", @"C:\a\b.dll",
            @"%ProgramFiles%\a.exe", "C:\\a\\b.exe\n", @"C:\" + new string('a', 260) + ".exe" })
            Expect("expected program " + (path ?? "missing").Trim(), "Expectation", Inspect(new Borrowed(0x5a5a), path, ServiceTrialStage.Disabled));
        Expect("no call for refused arguments", "0", fake_unexpected().ToString());

        List<string> imports = new List<string>();
        foreach (Type type in new[] { typeof(ServiceTrialPolicy), typeof(ServiceTrialSnapshot) })
            foreach (MethodInfo method in type.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly))
                if ((method.Attributes & MethodAttributes.PinvokeImpl) != 0) imports.Add(method.Name);
        imports.Sort(StringComparer.Ordinal);
        Expect("only queries are imported", "QueryServiceConfig2W QueryServiceConfigW QueryServiceObjectSecurity QueryServiceStatusEx", string.Join(" ", imports));
    }

    public static int Main()
    {
        CheckPolicy();
        CheckAccess();
        CheckReading();
        CheckArguments();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
