using System;

// Started by UserConfirmation in the session of the registered person. Asks once and takes no
// input. Its exit code counts only for the service that started this very process: running the
// file by hand shows the same window and tells nobody anything.
internal static class UserConfirmationApp
{
    private const int DeclinedBase = 0x20; // Plus UserConsentVerificationResult.

    [STAThread]
    public static int Main()
    {
        int result = ConsentInteropProbe.Verify("Mitomein",
            "Click here to confirm with Windows that it is you.\r\n\r\n"
                + "The registered virtual machine can then obtain host evidence\r\nuntil you sign out, for up to 24 hours. Close to refuse.",
            "Mitomein: allow the registered virtual machine to obtain host evidence for up to 24 hours.", 300);
        switch (result)
        {
            case 0: return (int)UserConfirmationExit.Verified;
            case 13: return DeclinedBase + ConsentInteropProbe.Detail;
            case 11:
            case 14: return ConsentInteropProbe.Detail; // An HRESULT.
            default: return result;
        }
    }
}
