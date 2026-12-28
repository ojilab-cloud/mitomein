using System;

// Unattended Windows trial of OwnLogon: reads this process only, no arguments, no prompt and
// no changes. Prints categories only, never an identifier, name, hash, length or time.
internal static class OwnLogonProbe
{
    public static int Main(string[] args)
    {
        if (args.Length != 0 || Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("ownLogon=unsupported");
            return 2;
        }
        foreach (string line in DescribeToken()) Console.WriteLine(line);
        WindowsLogon logon;
        LogonRefusal refusal = OwnLogon.TryRead(out logon);
        Console.WriteLine(refusal == LogonRefusal.None ? "ownLogon=ok" : "ownLogon=refused:" + refusal);
        return refusal == LogonRefusal.None ? 0 : 1;
    }

    // Every item is tried even if an earlier one fails, and before any session or account query.
    internal static string[] DescribeToken()
    {
        TokenItem[] items = { TokenItem.Elevation, TokenItem.Session, TokenItem.User, TokenItem.Statistics, TokenItem.LogonSid };
        return Array.ConvertAll(items, delegate(TokenItem item) {
            return "token" + item + "=" + Name(OwnLogon.CheckToken(item, false))
                + " oversized=" + Name(OwnLogon.CheckToken(item, true));
        });
    }

    private static string Name(TokenFault fault) { return fault == TokenFault.None ? "ok" : fault.ToString(); }
}
