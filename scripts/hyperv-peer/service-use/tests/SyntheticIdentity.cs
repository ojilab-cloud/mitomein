// Replaces UseServiceIdentity.cs in the offline checks only. Linux has neither LocalSystem nor service SIDs.
internal static class UseServiceIdentity
{
    internal static bool Dedicated = true;
    public static bool IsDedicatedSystemService() { return Dedicated; }
}
