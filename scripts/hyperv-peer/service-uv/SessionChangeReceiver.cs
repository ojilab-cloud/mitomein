using System;
using System.Runtime.InteropServices;

// Receives SERVICE_CONTROL_SESSIONCHANGE in the form of a HandlerEx callback. A notification only
// takes away what is tied to a logon. It never confirms a person or shows that the same logon
// continues. The holder decides which changes concern it.
internal sealed class SessionChangeReceiver
{
    private const int ControlSessionChange = 14, CallNotImplemented = 120;
    private const int FirstEvent = 1, LastEvent = 11; // WTS_CONSOLE_CONNECT to WTS_SESSION_TERMINATE.
    private const int NotificationSize = 8;           // WTSSESSION_NOTIFICATION: cbSize, dwSessionId.
    private readonly Action<uint, int> changed;
    private readonly Action unknown;

    /// <param name="changed">Receives the WTS event and its session.</param>
    /// <param name="unknown">Called when the event or its session cannot be read.</param>
    public SessionChangeReceiver(Action<uint, int> changed, Action unknown)
    {
        if (changed == null) throw new ArgumentNullException("changed");
        if (unknown == null) throw new ArgumentNullException("unknown");
        this.changed = changed;
        this.unknown = unknown;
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
        if (session < 0 || eventType < FirstEvent || eventType > LastEvent) unknown();
        else changed((uint)eventType, session);
        return 0;
    }
}
