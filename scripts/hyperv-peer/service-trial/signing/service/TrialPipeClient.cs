using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

// The service's end of the pipe. Connects once, to a pipe of the administrators only.
internal sealed class TrialPipeClient : IDisposable
{
    // Read and write data, read attributes, READ_CONTROL, SYNCHRONIZE. GENERIC_WRITE would also
    // ask for the right to create further instances, which the manager does not grant.
    private const uint Access = 0x120083;
    private const uint OpenExisting = 3, Overlapped = 0x40000000;
    // SECURITY_ANONYMOUS: the server may neither identify nor impersonate the service.
    private const uint Anonymous = 0x00100000;
    private const int OwnerInformation = 1, MaximumDescriptor = 1024;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern PipeHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetKernelObjectSecurity(PipeHandle pipe, int kind, [Out] byte[] descriptor, int capacity, out int length);

    private readonly PipeHandle pipe;
    private TrialPipeClient(PipeHandle pipe) { this.pipe = pipe; }

    public static TrialPipeClient Connect()
    {
        PipeHandle pipe = CreateFileW(TrialExchange.PipeName, Access, 0, IntPtr.Zero, OpenExisting, Overlapped | Anonymous, IntPtr.Zero);
        if (pipe.IsInvalid) throw new Win32Exception();
        try
        {
            // Someone without administrative rights cannot give an object this owner.
            byte[] descriptor = new byte[MaximumDescriptor];
            int length;
            if (!GetKernelObjectSecurity(pipe, OwnerInformation, descriptor, descriptor.Length, out length)) throw new Win32Exception();
            SecurityIdentifier owner = new RawSecurityDescriptor(descriptor, 0).Owner;
            TrialExchange.Require(owner != null && owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
            return new TrialPipeClient(pipe);
        }
        catch (Exception)
        {
            pipe.Dispose();
            throw;
        }
    }

    public byte[] ReadRequest(Func<bool> mayContinue)
    {
        return PipeTransfer.Read(pipe, TrialExchange.RequestLength, false, mayContinue);
    }

    public void WriteReply(byte[] reply, Func<bool> mayContinue) { PipeTransfer.Write(pipe, reply, mayContinue); }

    // Also tells the manager that nothing more will come.
    public void Dispose() { pipe.Dispose(); }
}
