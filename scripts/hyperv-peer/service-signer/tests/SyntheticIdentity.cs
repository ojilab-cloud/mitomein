using System.Security.Principal;

// Compiled instead of service-runtime/ServiceIdentity.cs, so the signer itself needs no
// parameter through which a caller could replace the identity check.
internal static class ServiceIdentity
{
    public static uint Result;
    public static SecurityIdentifier Account;

    public static uint Check(out SecurityIdentifier account)
    {
        account = Account;
        return Result;
    }
}
