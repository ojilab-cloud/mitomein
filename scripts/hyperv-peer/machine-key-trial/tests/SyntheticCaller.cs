// Compiled instead of ElevatedCaller.cs, so that the trial itself has no way to skip the check.
internal static class ElevatedCaller
{
    public static bool Allowed = true;
    public static bool IsAllowed() { return Allowed; }
}
