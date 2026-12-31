using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

/// <summary>Watches one run of one VM from the host: the held worker process, the VM state and the
/// uptime. Not connected to any service, evidence or signature. Read has the shape that
/// GuestRuntimeBinding asks for but does not meet its condition: nothing guarantees that these values
/// already show a restart or restore when the new run connects.</summary>
internal sealed class HostRunObserver : IDisposable
{
    private const uint Synchronize = 0x00100000, WaitTimeout = 0x102;
    private const int PollMilliseconds = 250;
    private static readonly TimeSpan Limit = TimeSpan.FromMilliseconds(RunContinuity.MaximumWidth);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern SafeWaitHandle OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeWaitHandle handle, uint milliseconds);

    private readonly Guid vmId;
    private readonly uint processId;
    private readonly SafeWaitHandle worker;
    private readonly RunContinuity run;
    private readonly ManualResetEvent stopping = new ManualResetEvent(false);
    private readonly Thread poller;

    /// <param name="vmId">The registered VM, never a guest claim.</param>
    /// <exception cref="RunRefusedException">Early: try again later with a new observer.</exception>
    /// <exception cref="VmInventoryRefusedException">The VM is not visible or not running normally.</exception>
    public HostRunObserver(Guid vmId)
    {
        this.vmId = vmId;
        processId = RunningVmInventory.ReadRun(vmId, Limit).ProcessId;
        worker = OpenProcess(Synchronize, false, processId);
        try
        {
            RunRefusedException.Require(!worker.IsInvalid, RunRefusal.Process);
            // The ID could have been reused before the open, but not while the handle is held.
            // So the run starts with a reading made after the open.
            run = new RunContinuity(Observe);
            poller = new Thread(Poll) { IsBackground = true };
            poller.Start();
        }
        catch
        {
            worker.Dispose();
            stopping.Dispose();
            throw;
        }
    }

    /// <summary>Reads the host again and returns the name of the run, or throws. After one failure,
    /// here or in the background, every later call throws.</summary>
    public string Read(Guid vmId)
    {
        RunRefusedException.Require(vmId == this.vmId, RunRefusal.Target);
        return run.Confirm();
    }

    public void Dispose()
    {
        run.End(); // From here on, nothing uses the handle.
        stopping.Set();
        poller.Join();
        worker.Dispose();
        stopping.Dispose();
    }

    // Finds states that pass between two calls of Read, such as a pause.
    private void Poll()
    {
        try { while (!stopping.WaitOne(PollMilliseconds)) run.Confirm(); }
        catch (Exception) { } // The run has ended; Read reports it.
    }

    private RunSample Observe()
    {
        RunningVmReading reading = RunningVmInventory.ReadRun(vmId, Limit);
        // An exited process stays exited, so this also covers the time before the reading.
        RunRefusedException.Require(reading.ProcessId == processId && WaitForSingleObject(worker, 0) == WaitTimeout,
            RunRefusal.Process);
        return new RunSample(Milliseconds(reading.Before), Milliseconds(reading.After), reading.OnTimeMilliseconds);
    }

    private static double Milliseconds(long timestamp) { return timestamp * 1000.0 / Stopwatch.Frequency; }
}
