using System;
using System.Collections.Generic;
using System.Text;

// The text of the receipt: what the elevated manager leaves for an ordinary caller. Both programs
// are compiled with this file, so there is one list of what may appear. Every item is always there,
// in this order, with a value from its list; anything else is refused by the writer and the reader.
// Every word is spelled out, for the reason given in ResultCode.cs.
internal static class TrialReceipt
{
    public const int MaximumLength = 1024;
    private const string NotReported = "NotReported"; // The key part gave no report, or was not called.
    private const string First = "receipt=MitomeinTrialReceipt1", Last = "end=Complete";
    private const int Marker = 0x53, NotRun = 13;

    // The refused calls and properties of MachineKeyTrial, without their blanks and underscores.
    private static readonly string[] checks = { "None", "Other", "exception", "caller", "provider", "SecurityDescrSupport", "ImplType",
        "TPM", "create", "ExportPolicy", "KeyUsage", "SecurityDescr", "finalize", "publickey", "PCPTPM2BNAME", "KeyType",
        "reopen", "identity", "service", "delete", "absence" };
    private static readonly string[] outcomes = { "NotAttempted", "Passed", "Failed", "FailedMayRemain", "SignedMayRemain", "Unknown" };
    private static readonly string[] logic = { "True", "False" };
    // An empty list means a status code; null one that may also be absent.
    private static readonly string[] status = new string[0], optionalStatus = null;

    private static readonly KeyValuePair<string, string[]>[] facts = {
        Item("stage", "Caller", "Provider", "Create", "Protect", "Finalize", "Inspect", "Reopen", "Use", "Delete", "Completed"),
        Item("check", checks), Item("status", status),
        Item("reopen", "NotAttempted", "Same", "Different", "Altered", "Denied", "Failed"), Item("reopenStatus", optionalStatus),
        Item("useStarted", logic), Item("service", "Unknown", "Passed", "DifferentKey", "Failed"),
        Item("createAttempted", logic), Item("finalize", "NotReached", "Failed", "Succeeded"),
        Item("deleteStatus", optionalStatus), Item("absenceStatus", optionalStatus), Item("releaseFailed", logic),
        Item("initialProtection", "unconfirmed"),
    };

    private static KeyValuePair<string, string[]> Item(string name, params string[] allowed)
    {
        return new KeyValuePair<string, string[]>(name, allowed);
    }

    // "Other" for a name that is not on the list, so that no free text gets any further.
    public static string CheckWord(string check)
    {
        if (string.IsNullOrEmpty(check)) return "None";
        string word = check.Replace(" ", "").Replace("_", "");
        return Array.IndexOf(checks, word) >= 0 ? word : "Other";
    }

    /// <param name="exitCode">What the manager is about to return for the same report.</param>
    public static byte[] Write(int exitCode, KeyTrialResult key)
    {
        StringBuilder text = new StringBuilder();
        Add(text, First);
        Add(text, "exitCode=0x" + exitCode.ToString("X8"));
        Add(text, "key.outcome=" + key.Outcome);
        Add(text, "key.mayRemain=" + key.MayRemain);
        TrialPolicy.Require(key.Facts.Count == 0 || key.Facts.Count == facts.Length);
        for (int i = 0; i < facts.Length; i++)
        {
            TrialPolicy.Require(key.Facts.Count == 0 || key.Facts[i].Key == facts[i].Key);
            Add(text, "key." + facts[i].Key + "=" + (key.Facts.Count == 0 ? NotReported : key.Facts[i].Value));
        }
        Add(text, Last);
        byte[] content = Encoding.ASCII.GetBytes(text.ToString());
        int code;
        Read(content, out code); // Never leaves a receipt that the reader would refuse.
        return content;
    }

    /// <summary>The lines between the first and the last one. Throws for everything that Write
    /// could not have made.</summary>
    public static IList<string> Read(byte[] content, out int exitCode)
    {
        TrialPolicy.Require(content.Length > 0 && content.Length <= MaximumLength);
        foreach (byte b in content) TrialPolicy.Require(b == '\n' || (b >= ' ' && b <= '~'));
        string[] lines = Encoding.ASCII.GetString(content).Split('\n');
        TrialPolicy.Require(lines.Length == facts.Length + 6 && lines[0] == First
            && lines[lines.Length - 2] == Last && lines[lines.Length - 1].Length == 0);

        string number = Value(lines[1], "exitCode");
        TrialPolicy.Require(IsStatus(number));
        exitCode = Convert.ToInt32(number, 16);
        string outcome = Value(lines[2], "key.outcome"), remains = Value(lines[3], "key.mayRemain");
        int key = Array.IndexOf(outcomes, outcome);
        // The exit code of a report says the same about the key.
        TrialPolicy.Require(exitCode >> 24 == Marker && (exitCode >> 20 & 15) != NotRun && key >= 0 && (exitCode >> 15 & 7) == key
            && remains == (key >= 3 ? "True" : "False"));

        // The manager can stop with any attempted result, but removes resources only after success.
        int stage = exitCode >> 20 & 15;
        TrialPolicy.Require(stage == 15 ? key >= 2 : stage == 8 ? key != 0
            : stage >= 9 && stage <= 12 ? key == 1 : key == 0);
        for (int shift = 0; shift < 15; shift += 3) TrialPolicy.Require((exitCode >> shift & 7) <= 3);

        bool reported = outcome != "NotAttempted" && outcome != "Unknown";
        Dictionary<string, string> values = new Dictionary<string, string>();
        for (int i = 0; i < facts.Length; i++)
        {
            string value = Value(lines[4 + i], "key." + facts[i].Key);
            values.Add(facts[i].Key, value);
            TrialPolicy.Require(reported ? Allows(facts[i].Value, value) : value == NotReported);
        }
        if (reported) RequireAgreement(outcome, values);

        List<string> result = new List<string>();
        for (int i = 1; i < lines.Length - 2; i++) result.Add(lines[i]);
        return result;
    }

    // Only what follows from the definitions in MachineKeyTrialReport and KeyOutcome.
    private static void RequireAgreement(string outcome, IDictionary<string, string> values)
    {
        string[] stages = facts[0].Value;
        int stage = Array.IndexOf(stages, values["stage"]), finalize = Array.IndexOf(stages, "Finalize");
        TrialPolicy.Require(values["finalize"] == (stage < finalize ? "NotReached" : stage == finalize ? "Failed" : "Succeeded")
            && (values["createAttempted"] == "True" || stage <= Array.IndexOf(stages, "Create")));
        bool used = values["useStarted"] == "True";
        bool absent = values["absenceStatus"] == "0x80090016";
        bool deleted = values["deleteStatus"] == "0x00000000";
        if (stage <= finalize)
            TrialPolicy.Require(values["reopen"] == "NotAttempted" && values["reopenStatus"] == "NotRecorded"
                && values["deleteStatus"] == "NotRecorded");
        TrialPolicy.Require(!used || (stage >= Array.IndexOf(stages, "Use")
            && (values["reopen"] == "Same" || values["reopen"] == "Denied")));
        TrialPolicy.Require(used || values["service"] == "Unknown");
        TrialPolicy.Require(deleted || values["absenceStatus"] == "NotRecorded");
        if (stage > finalize)
            TrialPolicy.Require(absent == (outcome == "Passed" || outcome == "Failed"));
        if (outcome == "Passed") TrialPolicy.Require(values["stage"] == "Completed" && values["releaseFailed"] == "False");
        if (outcome == "Passed" || outcome == "SignedMayRemain")
            TrialPolicy.Require(values["service"] == "Passed" && values["useStarted"] == "True");
        if (outcome == "FailedMayRemain") TrialPolicy.Require(values["service"] != "Passed" && values["createAttempted"] == "True");
    }

    private static bool Allows(string[] allowed, string value)
    {
        if (allowed == null) return value == "NotRecorded" || IsStatus(value);
        return allowed.Length == 0 ? IsStatus(value) : Array.IndexOf(allowed, value) >= 0;
    }

    // 0x and eight upper-case digits, the only spelling.
    public static bool IsStatus(string text)
    {
        if (text.Length != 10 || text[0] != '0' || text[1] != 'x') return false;
        for (int i = 2; i < text.Length; i++) if ("0123456789ABCDEF".IndexOf(text[i]) < 0) return false;
        return true;
    }

    private static string Value(string line, string name)
    {
        TrialPolicy.Require(line.StartsWith(name + "=", StringComparison.Ordinal));
        return line.Substring(name.Length + 1);
    }

    private static void Add(StringBuilder text, string line) { text.Append(line).Append('\n'); }
}
