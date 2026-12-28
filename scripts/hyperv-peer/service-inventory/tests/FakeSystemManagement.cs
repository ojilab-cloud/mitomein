using System;
using System.Collections.Generic;
using System.Threading;

// Linux-only stand-in for the System.Management members used by the reader. It returns
// scripted rows and records what was asked; it does not evaluate WQL or model Hyper-V.
namespace System.Management
{
    public static class Fake
    {
        public static readonly List<Dictionary<string, object>> Rows = new List<Dictionary<string, object>>();
        public static Exception ConnectError, RowError;
        public static ManualResetEvent Block;
        public static string LastPath, LastQuery;
        public static bool PrivilegesEnabled;
        public static int Queries, OpenHandles;

        public static void Reset()
        {
            Rows.Clear();
            ConnectError = RowError = null;
            Block = null;
            LastPath = LastQuery = null;
            PrivilegesEnabled = false;
            Queries = OpenHandles = 0;
        }
    }

    public enum ManagementStatus { Failed = unchecked((int)0x80041001), AccessDenied = unchecked((int)0x80041003), Timedout = 0x40004 }

    public class ManagementException : SystemException
    {
        private readonly ManagementStatus code;
        public ManagementException(ManagementStatus code) { this.code = code; }
        public ManagementStatus ErrorCode { get { return code; } }
    }

    public abstract class ManagementOptions { public TimeSpan Timeout { get; set; } }
    public class ConnectionOptions : ManagementOptions { public bool EnablePrivileges { get; set; } }
    public class EnumerationOptions : ManagementOptions
    {
        public bool ReturnImmediately { get; set; }
        public bool Rewindable { get; set; }
    }

    public class ManagementScope
    {
        public ManagementScope(string path, ConnectionOptions options)
        {
            Fake.LastPath = path;
            Fake.PrivilegesEnabled = options.EnablePrivileges;
        }
        public void Connect() { if (Fake.ConnectError != null) throw Fake.ConnectError; }
    }

    public class ObjectQuery { public ObjectQuery(string query) { Fake.LastQuery = query; } }

    public class Tracked : IDisposable
    {
        public Tracked() { Interlocked.Increment(ref Fake.OpenHandles); }
        public void Dispose() { Interlocked.Decrement(ref Fake.OpenHandles); }
    }

    public class ManagementObjectSearcher : Tracked
    {
        public ManagementObjectSearcher(ManagementScope scope, ObjectQuery query, EnumerationOptions options) { }
        public ManagementObjectCollection Get()
        {
            Interlocked.Increment(ref Fake.Queries);
            return new ManagementObjectCollection();
        }
    }

    public class ManagementObjectCollection : Tracked
    {
        public ManagementObjectEnumerator GetEnumerator() { return new ManagementObjectEnumerator(); }

        public class ManagementObjectEnumerator : Tracked
        {
            private int index = -1;
            public bool MoveNext()
            {
                ManualResetEvent block = Fake.Block;
                if (block != null) block.WaitOne();
                if (Fake.RowError != null) throw Fake.RowError;
                return ++index < Fake.Rows.Count;
            }
            public ManagementBaseObject Current { get { return new ManagementBaseObject(Fake.Rows[index]); } }
        }
    }

    public class ManagementBaseObject : Tracked
    {
        private readonly Dictionary<string, object> values;
        internal ManagementBaseObject(Dictionary<string, object> values) { this.values = values; }
        public object this[string name]
        {
            get
            {
                object value;
                if (!values.TryGetValue(name, out value)) throw new ManagementException(ManagementStatus.Failed);
                return value;
            }
        }
    }
}
