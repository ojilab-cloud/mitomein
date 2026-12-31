using System;
using System.Diagnostics;
using System.Management;
using System.Threading;

public enum VmInventoryRefusal { Target, TimedOut, AccessDenied, QueryFailed, NotVisible, Ambiguous, Malformed, NotRunning }

/// <summary>Carries only the refusal, never a VM ID, a provider message or a WMI value.</summary>
public sealed class VmInventoryRefusedException : Exception
{
    public VmInventoryRefusal Refusal { get; private set; }
    public VmInventoryRefusedException(VmInventoryRefusal refusal)
        : base("VM inventory refused: " + refusal) { Refusal = refusal; }
}

/// <summary>What the inventory reported about a VM that was running normally. The values were sampled
/// at an unknown instant between the two Stopwatch timestamps.</summary>
internal sealed class RunningVmReading
{
    public readonly uint ProcessId;
    public readonly ulong OnTimeMilliseconds;
    public readonly long Before, After;

    public RunningVmReading(uint processId, ulong onTimeMilliseconds, long before, long after)
    {
        ProcessId = processId;
        OnTimeMilliseconds = onTimeMilliseconds;
        Before = before;
        After = after;
    }
}

/// <summary>Read-only lookup of one VM in the local Hyper-V WMI v2 namespace, using the
/// caller's existing rights. It never lists other VMs, elevates, retries or caches.</summary>
public static class RunningVmInventory
{
    private const string Namespace = @"\\.\root\virtualization\v2";
    private const string SystemClass = "Msvm_ComputerSystem";
    private const ushort Enabled = 2, StatusOk = 2, HealthOk = 5;
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5);

    // A blocked WMI call cannot be cancelled. Allowing one lookup at a time keeps
    // repeated requests from accumulating blocked threads.
    private static readonly SemaphoreSlim Slot = new SemaphoreSlim(1, 1);

    /// <param name="acceptedVmId">SOCKADDR_HV.VmId from accept, never a guest claim.</param>
    /// <returns>The ID reported by the inventory, only if that VM was running normally.</returns>
    public static Guid RequireRunning(Guid acceptedVmId) { return RequireRunning(acceptedVmId, Limit); }

    internal static Guid RequireRunning(Guid acceptedVmId, TimeSpan limit)
    {
        Look(acceptedVmId, limit, false);
        return acceptedVmId;
    }

    /// <summary>Also reads the worker process and the uptime, under the same conditions.</summary>
    internal static RunningVmReading ReadRun(Guid vmId, TimeSpan limit) { return Look(vmId, limit, true); }

    private static RunningVmReading Look(Guid acceptedVmId, TimeSpan limit, bool withRun)
    {
        if (acceptedVmId == Guid.Empty) throw Refuse(VmInventoryRefusal.Target);
        Stopwatch elapsed = Stopwatch.StartNew();
        Func<TimeSpan> remaining = delegate
        {
            TimeSpan left = limit - elapsed.Elapsed;
            if (left <= TimeSpan.Zero) throw Refuse(VmInventoryRefusal.TimedOut);
            return left;
        };
        if (!Slot.Wait(remaining())) throw Refuse(VmInventoryRefusal.TimedOut);

        VmInventoryRefusal? refusal = VmInventoryRefusal.QueryFailed;
        RunningVmReading reading = null;
        Thread worker = new Thread(delegate()
        {
            try { reading = Query(acceptedVmId, remaining, withRun); refusal = null; }
            catch (Exception error) { refusal = Classify(error); }
            finally { Slot.Release(); }
        });
        worker.IsBackground = true;
        try { worker.Start(); }
        catch { Slot.Release(); throw Refuse(VmInventoryRefusal.QueryFailed); }

        // A late answer is discarded: the worker's result is read only after this join.
        if (!worker.Join(remaining())) throw Refuse(VmInventoryRefusal.TimedOut);
        remaining();
        if (refusal.HasValue) throw Refuse(refusal.Value);
        return reading;
    }

    private static RunningVmReading Query(Guid id, Func<TimeSpan> remaining, bool withRun)
    {
        string name = id.ToString("D").ToUpperInvariant();
        ConnectionOptions connection = new ConnectionOptions { EnablePrivileges = false, Timeout = remaining() };
        ManagementScope scope = new ManagementScope(Namespace, connection);
        scope.Connect();
        // The only variable part is the canonical text of a Guid.
        ObjectQuery query = new ObjectQuery("SELECT CreationClassName, Name, EnabledState, OperationalStatus, HealthState"
            + (withRun ? ", ProcessID, OnTimeInMilliseconds" : "") + " FROM " + SystemClass + " WHERE Name = '" + name + "'");
        EnumerationOptions options = new EnumerationOptions {
            ReturnImmediately = true, Rewindable = false, Timeout = remaining(),
        };
        RunningVmReading reading = null;
        long before = Stopwatch.GetTimestamp();
        using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(scope, query, options))
        using (ManagementObjectCollection systems = searcher.Get())
        using (ManagementObjectCollection.ManagementObjectEnumerator rows = systems.GetEnumerator())
        {
            if (!rows.MoveNext()) throw Refuse(VmInventoryRefusal.NotVisible);
            long after = Stopwatch.GetTimestamp();
            using (ManagementBaseObject system = rows.Current)
            {
                RequireRunning(system, name);
                if (withRun) reading = ReadRun(system, before, after);
            }
            if (rows.MoveNext())
            {
                rows.Current.Dispose();
                throw Refuse(VmInventoryRefusal.Ambiguous);
            }
        }
        return reading;
    }

    private static RunningVmReading ReadRun(ManagementBaseObject system, long before, long after)
    {
        uint? process = system["ProcessID"] as uint?;
        ulong? onTime = system["OnTimeInMilliseconds"] as ulong?;
        if (!process.HasValue || process.Value == 0 || !onTime.HasValue) throw Refuse(VmInventoryRefusal.Malformed);
        return new RunningVmReading(process.Value, onTime.Value, before, after);
    }

    // EnabledState alone also covers a VM that is migrating, applying a checkpoint or in
    // a critical condition, so any additional or abnormal status is refused.
    private static void RequireRunning(ManagementBaseObject system, string name)
    {
        string creationClass = system["CreationClassName"] as string;
        string reportedName = system["Name"] as string;
        ushort? enabled = system["EnabledState"] as ushort?;
        ushort? health = system["HealthState"] as ushort?;
        ushort[] operational = system["OperationalStatus"] as ushort[];
        if (!string.Equals(creationClass, SystemClass, StringComparison.Ordinal)
            || !string.Equals(reportedName, name, StringComparison.OrdinalIgnoreCase)
            || !enabled.HasValue || !health.HasValue || operational == null || operational.Length == 0)
            throw Refuse(VmInventoryRefusal.Malformed);
        if (enabled.Value != Enabled || health.Value != HealthOk
            || operational.Length != 1 || operational[0] != StatusOk)
            throw Refuse(VmInventoryRefusal.NotRunning);
    }

    private static VmInventoryRefusal Classify(Exception error)
    {
        VmInventoryRefusedException refused = error as VmInventoryRefusedException;
        if (refused != null) return refused.Refusal;
        if (error is UnauthorizedAccessException) return VmInventoryRefusal.AccessDenied;
        ManagementException management = error as ManagementException;
        if (management == null) return VmInventoryRefusal.QueryFailed;
        if (management.ErrorCode == ManagementStatus.AccessDenied) return VmInventoryRefusal.AccessDenied;
        if (management.ErrorCode == ManagementStatus.Timedout) return VmInventoryRefusal.TimedOut;
        return VmInventoryRefusal.QueryFailed;
    }

    private static VmInventoryRefusedException Refuse(VmInventoryRefusal refusal)
    {
        return new VmInventoryRefusedException(refusal);
    }
}
