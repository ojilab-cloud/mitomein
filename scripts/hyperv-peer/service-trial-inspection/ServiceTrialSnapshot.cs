using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

// The part of the service that could not be read, or that differs from the fixed policy.
internal enum ServiceTrialItem
{
    None, Environment, Expectation, Handle, Status, Type, Start, ErrorControl, Program, Account, Name, Dependencies,
    Recovery, Trigger, ServiceSid, Privileges, Protection, Access,
}

/// <summary>Carries only the item, never a value or an error of the operating system.</summary>
internal sealed class ServiceTrialUnreadableException : Exception
{
    public readonly ServiceTrialItem Item;
    public ServiceTrialUnreadableException(ServiceTrialItem item) : base("Service configuration unreadable: " + item) { Item = item; }
}

// What SCM reports through one service handle that the caller already holds. Read only: this
// file cannot find, open, create, change, start, stop or delete a service, and never closes
// the handle. The values may be out of date as soon as they are returned.
internal sealed class ServiceTrialSnapshot
{
    private const int InsufficientBuffer = 122, MaximumConfig = 8192, MaximumDescriptor = 65536;
    private const int OwnerAndDacl = 1 | 4;

    // SERVICE_CONFIG_* levels.
    private const int FailureActions = 2, DelayedAutoStart = 3, FailureActionsFlag = 4, ServiceSidInfo = 5,
        RequiredPrivileges = 6, TriggerInfo = 8, LaunchProtected = 12;

    public int StatusType, State, AcceptedControls, ExitCode, SpecificExitCode, ProcessId, StatusFlags;
    public int Type, Start, ErrorControl, Tag;
    public string Program, LoadOrderGroup, Account, DisplayName;
    public ReadOnlyCollection<string> Dependencies, Privileges; // Null when the list is not set.
    public int ResetPeriod, RecoveryActions, NonCrashRecovery, DelayedStart, Triggers, SidType, Protection;
    public string RebootMessage, RecoveryCommand;
    public RawSecurityDescriptor Security; // Owner and DACL.

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryServiceStatusEx(SafeHandle service, int level, IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryServiceConfigW(SafeHandle service, IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryServiceConfig2W(SafeHandle service, int level, IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryServiceObjectSecurity(SafeHandle service, int information, IntPtr buffer, int size, out int needed);

    private delegate bool Query(IntPtr buffer, int size, out int needed);

    private ServiceTrialSnapshot() { }

    /// <param name="service">Borrowed. Needs SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS and READ_CONTROL.</param>
    public static ServiceTrialSnapshot Read(SafeHandle service)
    {
        if (IntPtr.Size != 8) throw new ServiceTrialUnreadableException(ServiceTrialItem.Environment); // x64 offsets below.
        if (service == null || service.IsInvalid || service.IsClosed) throw new ServiceTrialUnreadableException(ServiceTrialItem.Handle);
        ServiceTrialSnapshot s = new ServiceTrialSnapshot();

        // QUERY_SERVICE_CONFIGW.
        Read(ServiceTrialItem.Type, 64, MaximumConfig, delegate(IntPtr b, int size, out int needed) {
            return QueryServiceConfigW(service, b, size, out needed);
        }, delegate(Answer a) {
            s.Type = a.Int32(0);
            s.Start = a.Int32(4);
            s.ErrorControl = a.Int32(8);
            s.Program = a.Text(16);
            s.LoadOrderGroup = a.Text(24);
            s.Tag = a.Int32(32);
            s.Dependencies = a.List(40);
            s.Account = a.Text(48);
            s.DisplayName = a.Text(56);
        });
        // SERVICE_FAILURE_ACTIONSW.
        ReadLevel(service, FailureActions, ServiceTrialItem.Recovery, 40, delegate(Answer a) {
            s.ResetPeriod = a.Int32(0);
            s.RebootMessage = a.Text(8);
            s.RecoveryCommand = a.Text(16);
            s.RecoveryActions = a.Int32(24);
        });
        ReadLevel(service, FailureActionsFlag, ServiceTrialItem.Recovery, 4, a => s.NonCrashRecovery = a.Int32(0));
        ReadLevel(service, DelayedAutoStart, ServiceTrialItem.Start, 4, a => s.DelayedStart = a.Int32(0));
        ReadLevel(service, TriggerInfo, ServiceTrialItem.Trigger, 24, a => s.Triggers = a.Int32(0));
        ReadLevel(service, ServiceSidInfo, ServiceTrialItem.ServiceSid, 4, a => s.SidType = a.Int32(0));
        ReadLevel(service, RequiredPrivileges, ServiceTrialItem.Privileges, 8, a => s.Privileges = a.List(0));
        ReadLevel(service, LaunchProtected, ServiceTrialItem.Protection, 4, a => s.Protection = a.Int32(0));
        Read(ServiceTrialItem.Access, 20, MaximumDescriptor, delegate(IntPtr b, int size, out int needed) {
            return QueryServiceObjectSecurity(service, OwnerAndDacl, b, size, out needed);
        }, a => s.Security = new RawSecurityDescriptor(a.Copy(), 0));
        // SERVICE_STATUS_PROCESS. Last, so that a start during the other reads is visible.
        Read(ServiceTrialItem.Status, 36, MaximumConfig, delegate(IntPtr b, int size, out int needed) {
            return QueryServiceStatusEx(service, 0, b, size, out needed);
        }, delegate(Answer a) {
            s.StatusType = a.Int32(0);
            s.State = a.Int32(4);
            s.AcceptedControls = a.Int32(8);
            s.ExitCode = a.Int32(12);
            s.SpecificExitCode = a.Int32(16);
            s.ProcessId = a.Int32(28);
            s.StatusFlags = a.Int32(32);
        });
        return s;
    }

    private static void ReadLevel(SafeHandle service, int level, ServiceTrialItem item, int header, Action<Answer> parse)
    {
        Read(item, header, MaximumConfig, delegate(IntPtr b, int size, out int needed) {
            return QueryServiceConfig2W(service, level, b, size, out needed);
        }, parse);
    }

    // Asks for the length, then reads once. A configuration that grew in between is unreadable.
    private static void Read(ServiceTrialItem item, int header, int maximum, Query query, Action<Answer> parse)
    {
        try
        {
            int size, ignored;
            if (query(IntPtr.Zero, 0, out size) || Marshal.GetLastWin32Error() != InsufficientBuffer
                || size < header || size > maximum) throw new ServiceTrialUnreadableException(item);
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.Copy(new byte[size], 0, buffer, size);
                if (!query(buffer, size, out ignored)) throw new ServiceTrialUnreadableException(item);
                parse(new Answer(buffer, size, header));
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        catch (ServiceTrialUnreadableException) { throw; }
        catch (Exception) { throw new ServiceTrialUnreadableException(item); }
    }

    // One answer. Its strings are absolute pointers to a place after the structure itself.
    private sealed class Answer
    {
        private readonly IntPtr buffer;
        private readonly int size, header;
        public Answer(IntPtr buffer, int size, int header) { this.buffer = buffer; this.size = size; this.header = header; }

        public int Int32(int offset) { return Marshal.ReadInt32(buffer, offset); }

        public byte[] Copy()
        {
            byte[] bytes = new byte[size];
            Marshal.Copy(buffer, bytes, 0, size);
            return bytes;
        }

        public string Text(int field)
        {
            int position = Start(field);
            return position < 0 ? null : Next(ref position);
        }

        // Strings that each end with a zero, ended by an empty one.
        public ReadOnlyCollection<string> List(int field)
        {
            int position = Start(field);
            if (position < 0) return null;
            List<string> values = new List<string>();
            for (string value = Next(ref position); value.Length > 0; value = Next(ref position)) values.Add(value);
            return values.AsReadOnly();
        }

        private int Start(int field)
        {
            IntPtr pointer = Marshal.ReadIntPtr(buffer, field);
            if (pointer == IntPtr.Zero) return -1;
            long offset = pointer.ToInt64() - buffer.ToInt64();
            if (offset < header || offset > size - 2) throw new InvalidOperationException();
            return (int)offset;
        }

        private string Next(ref int position)
        {
            int start = position;
            for (; position <= size - 2; position += 2)
            {
                if (Marshal.ReadInt16(buffer, position) != 0) continue;
                string value = Marshal.PtrToStringUni(new IntPtr(buffer.ToInt64() + start), (position - start) / 2);
                position += 2;
                return value;
            }
            throw new InvalidOperationException(); // Not terminated within the answer.
        }
    }
}
