using System;
using System.Diagnostics;
using System.Threading;

internal enum ServiceState { Stopped = 1, StartPending = 2, StopPending = 3, Running = 4 }

// Owns every state report. RUNNING only means that the process is alive; a zero exit code
// requires a completed provider check and work that ended because a stop was requested.
internal sealed partial class ServiceLifecycle
{
    // A signature may start during a wait; this bounds how late that wait notices it.
    private static readonly TimeSpan CheckInterval = TimeSpan.FromMilliseconds(250);

    private readonly Func<ServiceState, uint, bool> report;
    private readonly Func<uint> checkIdentity;
    private readonly Func<uint> checkProvider;
    private readonly Func<CancellationToken, SigningWindow, uint> serve;
    private readonly Action abandon;
    private readonly TimeSpan providerLimit;
    private readonly TimeSpan stopLimit;
    private readonly TimeSpan signingLimit;
    private SigningWindow signing; // Assigned once, by SigningWindow.CreateFor.

    // Mutable because SCM delivers controls on another thread; guarded by gate.
    private readonly object gate = new object();
    private ServiceState state = ServiceState.StartPending;

    private readonly CancellationTokenSource stop = new CancellationTokenSource();
    private readonly ManualResetEvent providerConfirmed = new ManualResetEvent(false);
    private readonly ManualResetEvent workerEnded = new ManualResetEvent(false);
    private uint workerResult = StopCode.ProviderNotObserved; // Read only after workerEnded.

    // abandon must end the process: a blocked CNG call cannot be cancelled, and STOPPED
    // must not be reported while the worker may still hold a provider handle.
    // serve runs on the worker only after the provider check and returns once stop is set.
    // It must sign only through the given window, which this thread watches.
    public ServiceLifecycle(Func<ServiceState, uint, bool> report, Func<uint> checkIdentity,
        Func<uint> checkProvider, Func<CancellationToken, SigningWindow, uint> serve, Action abandon,
        TimeSpan providerLimit, TimeSpan stopLimit, TimeSpan signingLimit)
    {
        this.report = report;
        this.checkIdentity = checkIdentity;
        this.checkProvider = checkProvider;
        this.serve = serve;
        this.abandon = abandon;
        this.providerLimit = providerLimit;
        this.stopLimit = stopLimit;
        this.signingLimit = signingLimit;
        SigningWindow.CreateFor(this);
    }

    public void Run()
    {
        if (!Enter(ServiceState.StartPending, StopCode.None)) { abandon(); return; }
        uint identity = checkIdentity();
        if (identity != StopCode.None) { Finish(identity); return; }

        // SCM may serialize service starts until RUNNING is accepted, and CNG may start a
        // service. The worker therefore does not exist before that report succeeds.
        if (!Enter(ServiceState.Running, StopCode.None)) { Finish(StopCode.StatusNotAccepted); return; }
        Thread worker = new Thread(Work);
        worker.IsBackground = true;
        bool ended;
        try
        {
            worker.Start();
            WaitHandle stopRequested = stop.Token.WaitHandle;
            int first = WaitHandle.WaitAny(new WaitHandle[] { workerEnded, stopRequested, providerConfirmed }, providerLimit);
            bool expired = first == WaitHandle.WaitTimeout
                || (first == 2 && !Await(TimeSpan.MaxValue, workerEnded, stopRequested));
            RequestStop();
            // A stop does not extend a signature: whichever limit comes first ends the process.
            ended = !expired && Await(stopLimit, workerEnded);
        }
        // Nobody watches from here on. This holds even if the process fails to end or the
        // work kept the window.
        finally { signing.Close(); }
        if (ended) Finish(workerResult);
        else abandon();
    }

    // Returns false if limit or the current signature's limit passes before any handle is set.
    private bool Await(TimeSpan limit, params WaitHandle[] handles)
    {
        Stopwatch waited = Stopwatch.StartNew();
        while (true)
        {
            TimeSpan left = limit - waited.Elapsed, signature = signing.Remaining();
            if (signature < left) left = signature;
            if (left <= TimeSpan.Zero) return WaitHandle.WaitAny(handles, 0) != WaitHandle.WaitTimeout;
            if (left > CheckInterval) left = CheckInterval;
            if (WaitHandle.WaitAny(handles, left) != WaitHandle.WaitTimeout) return true;
        }
    }

    public void RequestStop()
    {
        lock (gate)
        {
            // A rejected STOP_PENDING report does not cancel the stop itself.
            if (state == ServiceState.Running) Enter(ServiceState.StopPending, StopCode.None);
            stop.Cancel();
        }
    }

    private void Work()
    {
        try
        {
            if (stop.IsCancellationRequested) return;
            workerResult = checkProvider();
            if (workerResult != StopCode.None) return;
            providerConfirmed.Set();
            uint served = serve(stop.Token, signing);
            // Work that ends on its own is a failure even if it reports none.
            workerResult = served == StopCode.None && !stop.IsCancellationRequested ? StopCode.WorkerFaulted : served;
        }
        catch (Exception) { workerResult = StopCode.WorkerFaulted; }
        finally { workerEnded.Set(); }
    }

    private void Finish(uint code)
    {
        if (!Enter(ServiceState.Stopped, code)) abandon();
    }

    private bool Enter(ServiceState next, uint code)
    {
        lock (gate)
        {
            state = next;
            return report(next, code);
        }
    }
}
