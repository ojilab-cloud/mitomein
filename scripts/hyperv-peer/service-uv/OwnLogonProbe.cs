using System;

// Unattended Windows trial of OwnLogon: one read of this process, no arguments, no prompt and
// no changes. Prints a category only, never an identifier, name, hash or time.
internal static class OwnLogonProbe
{
    public static int Main(string[] args)
    {
        if (args.Length != 0 || Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("ownLogon=unsupported");
            return 2;
        }
        WindowsLogon logon;
        LogonRefusal refusal = OwnLogon.TryRead(out logon);
        Console.WriteLine(refusal == LogonRefusal.None ? "ownLogon=ok" : "ownLogon=refused:" + refusal);
        return refusal == LogonRefusal.None ? 0 : 1;
    }
}
