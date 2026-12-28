using System;
using System.Threading;

internal enum ServiceState { Stopped = 1, StartPending = 2, StopPending = 3, Running = 4 }

// Owns every state report. RUNNING only means that the process is alive; a zero exit code
// requires a completed provider check followed by a requested stop.
internal sealed class ServiceLifecycle
{
    private readonly Func<ServiceState, uint, bool> report;
    private readonly Func<uint> checkIdentity;
    private readonly Func<uint> checkProvider;
    private readonly Action abandon;
    private readonly TimeSpan providerLimit;
    private readonly TimeSpan stopLimit;

    // Mutable because SCM delivers controls on another thread; guarded by gate.
    private readonly object gate = new object();
    private ServiceState state = ServiceState.StartPending;

    private readonly ManualResetEvent stopRequested = new ManualResetEvent(false);
    private readonly ManualResetEvent providerConfirmed = new ManualResetEvent(false);
    private readonly ManualResetEvent workerEnded = new ManualResetEvent(false);
    private uint workerResult = StopCode.ProviderNotObserved; // Read only after joining the worker.

    // abandon must end the process: a blocked CNG call cannot be cancelled, and STOPPED
    // must not be reported while the worker may still hold a provider handle.
    public ServiceLifecycle(Func<ServiceState, uint, bool> report, Func<uint> checkIdentity,
        Func<uint> checkProvider, Action abandon, TimeSpan providerLimit, TimeSpan stopLimit)
    {
        this.report = report;
        this.checkIdentity = checkIdentity;
        this.checkProvider = checkProvider;
        this.abandon = abandon;
        this.providerLimit = providerLimit;
        this.stopLimit = stopLimit;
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
        worker.Start();

        int first = WaitHandle.WaitAny(new WaitHandle[] { workerEnded, stopRequested, providerConfirmed }, providerLimit);
        if (first == 2) WaitHandle.WaitAny(new WaitHandle[] { workerEnded, stopRequested });
        RequestStop();
        if (first == WaitHandle.WaitTimeout || !worker.Join(stopLimit)) { abandon(); return; }
        Finish(workerResult);
    }

    public void RequestStop()
    {
        lock (gate)
        {
            // A rejected STOP_PENDING report does not cancel the stop itself.
            if (state == ServiceState.Running) Enter(ServiceState.StopPending, StopCode.None);
            stopRequested.Set();
        }
    }

    private void Work()
    {
        try
        {
            if (stopRequested.WaitOne(0)) return;
            workerResult = checkProvider();
            if (workerResult != StopCode.None) return;
            providerConfirmed.Set();
            stopRequested.WaitOne();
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
