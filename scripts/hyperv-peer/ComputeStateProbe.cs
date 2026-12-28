using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Web.Script.Serialization;

// Query only one requested ID. A miss is not evidence that the VM is stopped.
// Do not open a compute-system handle (that API requires GENERIC_ALL).
public static class ComputeStateProbe
{
    [DllImport("computecore.dll", ExactSpelling = true)]
    private static extern IntPtr HcsCreateOperation(IntPtr context, IntPtr callback);
    [DllImport("computecore.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int HcsEnumerateComputeSystems(string query, IntPtr operation);
    [DllImport("computecore.dll", ExactSpelling = true)]
    private static extern int HcsWaitForOperationResult(IntPtr operation, uint timeout, out IntPtr result);
    [DllImport("computecore.dll", ExactSpelling = true)]
    private static extern void HcsCloseOperation(IntPtr operation);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr pointer);

    private sealed class Row
    {
        public string Id { get; set; }
        public string SystemType { get; set; }
        public string State { get; set; }
        public string RuntimeId { get; set; }
    }

    public static string Check(Guid target)
    {
        if (target == Guid.Empty || IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT)
            return "unsupported";
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return "standard-user-required";
        }
        IntPtr operation = HcsCreateOperation(IntPtr.Zero, IntPtr.Zero);
        if (operation == IntPtr.Zero) return "operation-unavailable";
        try
        {
            string query = "{\"Ids\":[\"" + target.ToString("D") + "\"]}";
            int status = HcsEnumerateComputeSystems(query, operation);
            if (status < 0) return "query=0x" + status.ToString("X8");
            IntPtr result;
            status = HcsWaitForOperationResult(operation, 5000, out result);
            try
            {
                if (status != 0) return "result=0x" + status.ToString("X8");
                if (result == IntPtr.Zero) return "no-document";
                Row[] rows = new JavaScriptSerializer().Deserialize<Row[]>(Marshal.PtrToStringUni(result));
                if (rows == null || rows.Length != 1) return "no-single-match";
                Guid id, runtime;
                if (!Guid.TryParse(rows[0].Id, out id) || id != target) return "id-mismatch";
                bool hasRuntime = Guid.TryParse(rows[0].RuntimeId, out runtime) && runtime != Guid.Empty;
                return "matched=True vm=" + (rows[0].SystemType == "VirtualMachine")
                    + " running=" + (rows[0].State == "Running") + " hasRuntimeId=" + hasRuntime
                    + " distinctFromVmId=" + (hasRuntime && runtime != id);
            }
            catch { return "unexpected-document"; }
            finally { if (result != IntPtr.Zero) LocalFree(result); }
        }
        finally { HcsCloseOperation(operation); }
    }
}
