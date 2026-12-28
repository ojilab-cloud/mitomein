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

    // A separate, manually approved observation. No elevation or retry in code.
    public static int Main(string[] args)
    {
        Guid target;
        if (args.Length != 2 || args[0] != "--read-once" || !Guid.TryParseExact(args[1], "D", out target)
            || target == Guid.Empty || IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return 2;
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || !new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
        }
        try
        {
            string summary = Check(target);
            Console.WriteLine(summary);
            return summary.StartsWith("matched=True vm=True running=True ", StringComparison.Ordinal) ? 0 : 1;
        }
        catch (Exception error) { Console.WriteLine("error=0x{0:X8}", error.HResult); return 3; }
    }

    private static string Check(Guid target)
    {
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
                if (rows == null) return "unexpected-document";
                if (rows.Length == 0) return "no-match";
                if (rows.Length != 1) return "unexpected-multiple";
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
