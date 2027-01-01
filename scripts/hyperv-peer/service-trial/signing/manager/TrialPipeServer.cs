using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;

// The manager's end: the only instance of the fixed pipe, for one connection and one exchange.
internal sealed class TrialPipeServer : IDisposable
{
    private const int Duplex = 3, FirstInstance = 0x80000, Overlapped = 0x40000000;
    private const int RejectRemoteClients = 8; // With byte type, byte reading and waiting, all 0.
    private const int BufferSize = 256;
    // Owned by the administrators, and only the service may connect: read and write data, read
    // attributes, READ_CONTROL and SYNCHRONIZE, but not create an instance.
    private const string Protection = "O:BAG:BAD:P(A;;0x120083;;;" + HostPreflight.ServiceSid + ")";
    private static readonly TimeSpan ConnectLimit = TimeSpan.FromSeconds(10);
    // Longer than the service allows one signature.
    private static readonly TimeSpan ExchangeLimit = TimeSpan.FromSeconds(45);

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern PipeHandle CreateNamedPipeW(string name, int openMode, int pipeMode, int instances, int output, int input, int timeout, ref SecurityAttributes security);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(PipeHandle pipe, out int id);

    private readonly PipeHandle pipe;
    private readonly Func<TimeSpan> elapsed;
    private ITrialProcess client;
    private bool acceptAttempted, exchangeAttempted;

    private TrialPipeServer(PipeHandle pipe, Func<TimeSpan> elapsed) { this.pipe = pipe; this.elapsed = elapsed; }

    // Fails if anyone already has the name.
    public static TrialPipeServer Create(Func<TimeSpan> elapsed)
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(Protection);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        IntPtr memory = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, memory, bytes.Length);
            SecurityAttributes security = new SecurityAttributes {
                Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = memory };
            PipeHandle pipe = CreateNamedPipeW(TrialExchange.PipeName, Duplex | FirstInstance | Overlapped, RejectRemoteClients,
                1, BufferSize, BufferSize, 0, ref security);
            if (pipe.IsInvalid) throw new Win32Exception();
            return new TrialPipeServer(pipe, elapsed);
        }
        finally { Marshal.FreeHGlobal(memory); }
    }

    // Once only. Throws unless the client is the process that the trial holds open: while its handle
    // is open and it has not ended, no other process can have its number.
    public void Accept(ITrialProcess process)
    {
        TrialPolicy.Require(!acceptAttempted);
        acceptAttempted = true;
        PipeTransfer.Connect(pipe, Within(ConnectLimit));
        RequireClient(process);
        client = process;
    }

    public bool ExchangeAttempted { get { return exchangeAttempted; } }

    // Repeats what Accept established. Until Exchange is called, the service was asked nothing.
    public void RequireReady()
    {
        TrialPolicy.Require(client != null && !exchangeAttempted);
        RequireClient(client);
    }

    // Once only. Any exception leaves open what the service did.
    public byte[] Exchange(byte[] request)
    {
        TrialPolicy.Require(client != null && !exchangeAttempted);
        exchangeAttempted = true;
        Func<bool> mayContinue = Within(ExchangeLimit);
        PipeTransfer.Write(pipe, request, mayContinue);
        return PipeTransfer.Read(pipe, TrialExchange.ReplyLength, true, mayContinue);
    }

    private void RequireClient(ITrialProcess process)
    {
        int id;
        TrialPolicy.Require(GetNamedPipeClientProcessId(pipe, out id) && id == process.Id && !process.HasExited);
    }

    private Func<bool> Within(TimeSpan limit)
    {
        TimeSpan began = elapsed();
        return delegate { return elapsed() - began < limit; };
    }

    public void Dispose() { pipe.Dispose(); }
}
