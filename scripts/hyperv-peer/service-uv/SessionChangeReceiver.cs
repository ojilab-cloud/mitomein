using System;
using System.Runtime.InteropServices;

// Receives SERVICE_CONTROL_SESSIONCHANGE in the form of a HandlerEx callback. Not connected:
// no service registers it or accepts this control. A notification only takes a verification
// away. It never confirms a person or shows that the same logon continues.
internal sealed class SessionChangeReceiver
{
    private const int ControlSessionChange = 14, CallNotImplemented = 120;
    private const int FirstEvent = 1, LastEvent = 11; // WTS_CONSOLE_CONNECT to WTS_SESSION_TERMINATE.
    private const int NotificationSize = 8;           // WTSSESSION_NOTIFICATION: cbSize, dwSessionId.
    private readonly SessionUserVerification verification;

    public SessionChangeReceiver(SessionUserVerification verification)
    {
        if (verification == null) throw new ArgumentNullException("verification");
        this.verification = verification;
    }

    // Only copies two integers and takes a short lock, so it does not delay SCM. The data
    // belongs to SCM and is not kept after returning.
    public int Handle(int control, int eventType, IntPtr eventData, IntPtr context)
    {
        if (control != ControlSessionChange) return CallNotImplemented;
        int session = -1;
        if (eventData != IntPtr.Zero && Marshal.ReadInt32(eventData) == NotificationSize)
            session = Marshal.ReadInt32(eventData, 4);
        // Even a lock is not a known harmless change when its session is unreadable.
        if (session < 0 || eventType < FirstEvent || eventType > LastEvent) verification.SessionUnknown();
        else verification.SessionChanged((uint)eventType, session);
        return 0;
    }
}
