using System;
using System.Collections.Generic;
using System.Management;
using System.Threading;

// Runs the reader against FakeSystemManagement.cs. Nothing here is evidence about WMI,
// Hyper-V permissions or a real VM.
internal static class InventoryChecks
{
    private static readonly Guid Vm = new Guid("0a1b2c3d-1111-2222-3333-444455556666");
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(5), Short = TimeSpan.FromMilliseconds(200);
    private static int failures;

    private static void Expect(string name, object expected, object actual)
    {
        bool passed = Equals(expected, actual);
        if (!passed) failures++;
        Console.WriteLine("{0} {1}{2}", passed ? "ok  " : "FAIL", name,
            passed ? "" : string.Format(" (expected {0}, actual {1})", expected, actual));
    }

    private static string Look(Guid id, TimeSpan limit)
    {
        try { return RunningVmInventory.RequireRunning(id, limit) == id ? "Running" : "WrongId"; }
        catch (VmInventoryRefusedException error) { return error.Refusal.ToString(); }
    }

    private static Dictionary<string, object> Row()
    {
        return new Dictionary<string, object> {
            { "CreationClassName", "Msvm_ComputerSystem" }, { "Name", "0A1B2C3D-1111-2222-3333-444455556666" },
            { "EnabledState", (ushort)2 }, { "HealthState", (ushort)5 }, { "OperationalStatus", new ushort[] { 2 } },
        };
    }

    private static void With(string name, string expected, string property, object value)
    {
        Fake.Reset();
        Dictionary<string, object> row = Row();
        row[property] = value;
        Fake.Rows.Add(row);
        Expect(name, expected, Look(Vm, Limit));
        Expect(name + ": released", 0, Fake.OpenHandles);
    }

    private static void Failing(string name, string expected, Exception connect, Exception row)
    {
        Fake.Reset();
        Fake.Rows.Add(Row());
        Fake.ConnectError = connect;
        Fake.RowError = row;
        Expect(name, expected, Look(Vm, Limit));
        Expect(name + ": released", 0, Fake.OpenHandles);
    }

    private static void CheckTarget()
    {
        With("running VM", "Running", "EnabledState", (ushort)2);
        Expect("local v2 namespace", @"\\.\root\virtualization\v2", Fake.LastPath);
        Expect("query names one VM only", true,
            Fake.LastQuery.EndsWith(" FROM Msvm_ComputerSystem WHERE Name = '0A1B2C3D-1111-2222-3333-444455556666'", StringComparison.Ordinal));
        Expect("no privilege is enabled", false, Fake.PrivilegesEnabled);

        Fake.Reset();
        Fake.Rows.Add(Row());
        Expect("zero ID", "Target", Look(Guid.Empty, Limit));
        Expect("zero ID is not queried", 0, Fake.Queries);
        With("another VM returned", "Malformed", "Name", "0A1B2C3D-1111-2222-3333-444455556667");
        With("another class returned", "Malformed", "CreationClassName", "Msvm_PlannedComputerSystem");

        Fake.Reset();
        Expect("no visible VM", "NotVisible", Look(Vm, Limit));
        Fake.Rows.Add(Row());
        Fake.Rows.Add(Row());
        Expect("two rows", "Ambiguous", Look(Vm, Limit));
        Expect("two rows: released", 0, Fake.OpenHandles);
    }

    private static void CheckState()
    {
        // Every other CIM/Hyper-V state, including unknown, off, stopping, paused, saved and starting.
        foreach (int state in new[] { 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 32768, 32769, 32770, 32771, 32773, 32774, 32776, 32777 })
            With("EnabledState " + state, "NotRunning", "EnabledState", (ushort)state);
        With("critical health", "NotRunning", "HealthState", (ushort)25);
        With("migrating while enabled", "NotRunning", "OperationalStatus", new ushort[] { 2, 32774 });
        With("degraded status", "NotRunning", "OperationalStatus", new ushort[] { 3 });
        foreach (string property in new[] { "CreationClassName", "Name", "EnabledState", "HealthState", "OperationalStatus" })
            With("null " + property, "Malformed", property, null);
        With("empty OperationalStatus", "Malformed", "OperationalStatus", new ushort[0]);
        With("textual EnabledState", "Malformed", "EnabledState", "2");
    }

    private static void CheckRun()
    {
        Func<object, object, string> read = (process, onTime) =>
        {
            Fake.Reset();
            Dictionary<string, object> row = Row();
            row["ProcessID"] = process;
            row["OnTimeInMilliseconds"] = onTime;
            Fake.Rows.Add(row);
            try
            {
                RunningVmReading reading = RunningVmInventory.ReadRun(Vm, Limit);
                return reading.ProcessId + " " + reading.OnTimeMilliseconds + " " + (reading.Before <= reading.After);
            }
            catch (VmInventoryRefusedException error) { return error.Refusal.ToString(); }
        };
        Expect("process and uptime", "7 9 True", read(7u, 9ul));
        Expect("no worker process", "Malformed", read(null, 9ul));
        Expect("zero worker process", "Malformed", read(0u, 9ul));
        Expect("no uptime", "Malformed", read(7u, null));
    }

    private static void CheckFailures()
    {
        Failing("connect denied", "AccessDenied", new UnauthorizedAccessException(), null);
        Failing("WMI denied", "AccessDenied", null, new ManagementException(ManagementStatus.AccessDenied));
        Failing("WMI timeout", "TimedOut", null, new ManagementException(ManagementStatus.Timedout));
        Failing("WMI failure", "QueryFailed", null, new ManagementException(ManagementStatus.Failed));
        Failing("unexpected failure", "QueryFailed", null, new InvalidOperationException());

        Fake.Reset();
        Fake.Rows.Add(Row());
        ManualResetEvent block = Fake.Block = new ManualResetEvent(false);
        Expect("blocked WMI call", "TimedOut", Look(Vm, Short));
        Expect("lookup behind a blocked call", "TimedOut", Look(Vm, Short));
        Expect("blocked calls do not accumulate", 1, Fake.Queries);
        Fake.Block = null;
        block.Set();
        Expect("recovers after the blocked call ends", "Running", Look(Vm, Limit));

        Fake.Reset();
        Fake.Rows.Add(Row());
        int succeeded = 0;
        Thread[] threads = new Thread[8];
        for (int i = 0; i < threads.Length; i++)
            (threads[i] = new Thread(delegate() { if (Look(Vm, Limit) == "Running") Interlocked.Increment(ref succeeded); })).Start();
        foreach (Thread thread in threads) thread.Join();
        Expect("concurrent lookups each succeed", 8, succeeded);
        Expect("concurrent lookups are not cached", 8, Fake.Queries);
    }

    public static int Main()
    {
        CheckTarget();
        CheckState();
        CheckRun();
        CheckFailures();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
