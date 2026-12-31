using System;
using System.Security.Cryptography;

// Early: the VM has not run long enough for a restart to be told apart from reading delays.
internal enum RunRefusal { Target, Process, Unreadable, Early, Shifted, Gap, Ended }

// Carries only the reason, never a VM ID, process ID or uptime.
internal sealed class RunRefusedException : Exception
{
    public RunRefusal Refusal { get; private set; }
    public RunRefusedException(RunRefusal refusal) : base("Run refused: " + refusal) { Refusal = refusal; }

    internal static void Require(bool condition, RunRefusal refusal)
    {
        if (!condition) throw new RunRefusedException(refusal);
    }
}

/// <summary>One uptime reading. The uptime was sampled at an unknown instant between the two
/// times, which are milliseconds on one monotonic host clock.</summary>
internal struct RunSample
{
    public readonly double Before, After, Uptime;
    public RunSample(double before, double after, double uptime) { Before = before; After = after; Uptime = uptime; }
}

/// <summary>Names one uninterrupted observation of a run with a random value, and withdraws it for
/// good at the first reading that fails or does not fit. A later run needs a new instance, which
/// has another name.
/// Each reading bounds when the run started. All bounds of one run overlap. A restart after the first
/// reading moves the start past them, provided that the uptime then counts from the restart or later.
/// Hyper-V was seen to do that, but does not document when a reading starts to show it.</summary>
internal sealed class RunContinuity
{
    // Chosen limits, not measured ones. Exceeding them only refuses.
    internal const double MaximumWidth = 1000, MaximumGap = 3000;
    private const double Rounding = 1; // The uptime has whole milliseconds.

    private readonly object gate = new object();
    private readonly Func<RunSample> observe;
    private string name;
    private double earliestStart, latestStart, lastBefore;

    /// <param name="observe">Makes a new reading on every call. Throws unless it is about the
    /// same VM and the VM is running.</param>
    public RunContinuity(Func<RunSample> observe)
    {
        if (observe == null) throw new ArgumentNullException("observe");
        this.observe = observe;
        RunSample first = Observe();
        // The first and a later reading can together misplace a start by both widths. With less
        // uptime than that, a restart in between could still fit the bounds.
        RunRefusedException.Require(first.Uptime > first.After - first.Before + MaximumWidth + 3 * Rounding, RunRefusal.Early);
        earliestStart = first.Before - first.Uptime - Rounding;
        latestStart = first.After - first.Uptime + Rounding;
        lastBefore = first.Before;
        byte[] random = new byte[32];
        using (RandomNumberGenerator source = RandomNumberGenerator.Create()) source.GetBytes(random);
        name = Convert.ToBase64String(random).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Makes a new reading, never answers from an earlier one, and returns the name.</summary>
    public string Confirm()
    {
        lock (gate)
        {
            RunRefusedException.Require(name != null, RunRefusal.Ended);
            string confirmed = name;
            name = null; // Any exception below leaves the run ended.
            RunSample sample = Observe();
            RunRefusedException.Require(sample.After - lastBefore <= MaximumGap, RunRefusal.Gap);
            earliestStart = Math.Max(earliestStart, sample.Before - sample.Uptime - Rounding);
            latestStart = Math.Min(latestStart, sample.After - sample.Uptime + Rounding);
            RunRefusedException.Require(earliestStart <= latestStart, RunRefusal.Shifted);
            lastBefore = sample.Before;
            return name = confirmed;
        }
    }

    /// <summary>Waits for a reading in progress. None starts afterwards.</summary>
    public void End() { lock (gate) name = null; }

    private RunSample Observe()
    {
        RunSample sample = observe();
        double width = sample.After - sample.Before;
        RunRefusedException.Require(width >= 0 && width <= MaximumWidth && sample.Uptime >= 0, RunRefusal.Unreadable);
        return sample;
    }
}
