using System;
using System.Runtime.InteropServices;

// Joins the queries, the placement, the SCM adapter and the key channel into the host of one trial.
// It decides nothing: every answer and every exception of the parts reaches the flow unchanged.
// Trial only. It has no entry point and has never run on Windows.
internal sealed class TrialHost : ITrialHost, IDisposable
{
    private const double LongestPause = 60000;

    // Does not count time that the computer sleeps, in which the service would not be observed.
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool QueryUnbiasedInterruptTime(out long hundredNanoseconds);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern void Sleep(int milliseconds);

    // Opened by the first question about it, so that a failure ends in a report.
    private TrialPlacement placement;

    private TrialHost() { }

    /// <summary>Runs the one trial. The only way to get a host, so that the parent directory
    /// stays open until the flow has released the directory and looked for what is left.</summary>
    /// <param name="expectedSha256">Must come from the approval, not from the artifact's source.</param>
    /// <param name="expectedPath">Must come from the approval too, never from TrialPolicy or this host.</param>
    public static TrialReport Run(byte[] content, byte[] expectedSha256, string expectedPath)
    {
        using (TrialHost host = new TrialHost()) return ServiceTrial.Run(host, content, expectedSha256, expectedPath);
    }

    public TimeSpan Elapsed
    {
        get
        {
            long ticks;
            TrialPolicy.Require(QueryUnbiasedInterruptTime(out ticks));
            return TimeSpan.FromTicks(ticks);
        }
    }

    public void Pause(TimeSpan duration)
    {
        // -1 would never return.
        TrialPolicy.Require(duration.TotalMilliseconds >= 1 && duration.TotalMilliseconds <= LongestPause);
        Sleep((int)duration.TotalMilliseconds);
    }

    public Presence FindService() { return HostPreflight.FindService(); }
    public Presence FindProfile() { return HostPreflight.FindProfile(); }
    public LogonRightFacts ReadLogonRight() { return HostPreflight.ReadLogonRight(); }

    public Presence FindDirectory() { return OpenPlacement().FindDirectory(); }
    public byte[] ReadParentDescriptor() { return OpenPlacement().ReadParentDescriptor(); }

    // On the clock of the flow, which does not count sleep.
    public ITrialKeyChannel OpenKeyChannel() { return TrialKeyChannel.Open(delegate { return Elapsed; }); }

    public Creation CreateDirectory(out ITrialDirectory directory)
    {
        directory = null;
        // Only below the very object whose protection was read before.
        return placement == null ? Creation.Refused : placement.CreateDirectory(out directory);
    }

    public Creation CreateDisabledService(string imagePath, out ITrialService service)
    {
        return ScmTrialService.CreateDisabled(imagePath, out service);
    }

    private TrialPlacement OpenPlacement()
    {
        if (placement == null) placement = new TrialPlacement();
        return placement;
    }

    public void Dispose() { if (placement != null) placement.Dispose(); }
}
