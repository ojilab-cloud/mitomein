using System;
using System.Diagnostics;

// Bounds one signature at a time on a monotonic clock. A blocked signature cannot be
// cancelled, so passing the limit closes the window for the rest of the process.
internal sealed class SigningWindow
{
    private enum State { Idle, Signing, Closed }

    private readonly TimeSpan limit;
    private readonly object gate = new object(); // Never held while signing.
    private readonly Stopwatch elapsed = new Stopwatch();
    private State state = State.Idle;

    public SigningWindow(TimeSpan limit) { this.limit = limit; }

    // Returns the signature only if it completed before the limit and before Close.
    // sign must release its key handles before it returns.
    public byte[] Run(Func<byte[]> sign)
    {
        lock (gate)
        {
            if (state != State.Idle) throw new InvalidOperationException("No signature may start.");
            state = State.Signing;
            elapsed.Restart();
        }
        byte[] signature;
        bool completed = false;
        try { signature = sign(); }
        finally { completed = Complete(); }
        if (!completed) throw new TimeoutException("The signature is too late.");
        return signature;
    }

    // Time left for the current signature, the whole limit if there is none, or zero once
    // closed. Observing an expired signature closes the window.
    public TimeSpan Remaining()
    {
        lock (gate)
        {
            if (state == State.Idle) return limit;
            TimeSpan left = limit - elapsed.Elapsed;
            if (left <= TimeSpan.Zero) state = State.Closed;
            return state == State.Closed ? TimeSpan.Zero : left;
        }
    }

    public void Close()
    {
        lock (gate) state = State.Closed;
    }

    private bool Complete()
    {
        lock (gate)
        {
            if (Remaining() == TimeSpan.Zero) return false;
            state = State.Idle;
            return true;
        }
    }
}
