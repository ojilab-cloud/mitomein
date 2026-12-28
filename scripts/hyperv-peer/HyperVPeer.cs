using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

// This is a local transport probe, not an authentication or attestation service.
public sealed class HyperVPeerProbe : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Address
    {
        public ushort Family;
        public ushort Reserved;
        public Guid VmId;
        public Guid ServiceId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TimeValue { public int Seconds; public int Microseconds; }

    private static readonly UIntPtr Invalid = new UIntPtr(UInt64.MaxValue);
    private UIntPtr listener = Invalid;
    private UIntPtr peer = Invalid;
    private bool started;
    private readonly Stopwatch clock = Stopwatch.StartNew();
    private readonly int deadlineMs;
    public Guid PeerVmId { get; private set; }
    public string Challenge { get; private set; }

    [DllImport("Ws2_32.dll")] private static extern int WSAStartup(ushort version, IntPtr data);
    [DllImport("Ws2_32.dll")] private static extern int WSACleanup();
    [DllImport("Ws2_32.dll")] private static extern int WSAGetLastError();
    [DllImport("Ws2_32.dll")] private static extern UIntPtr socket(int family, int type, int protocol);
    [DllImport("Ws2_32.dll")] private static extern int bind(UIntPtr s, ref Address address, int length);
    [DllImport("Ws2_32.dll")] private static extern int listen(UIntPtr s, int backlog);
    [DllImport("Ws2_32.dll")] private static extern UIntPtr accept(UIntPtr s, out Address address, ref int length);
    [DllImport("Ws2_32.dll")] private static extern int ioctlsocket(UIntPtr s, uint command, ref uint value);
    [DllImport("Ws2_32.dll")] private static extern int select(int ignored, byte[] read, byte[] write, IntPtr error, ref TimeValue timeout);
    [DllImport("Ws2_32.dll")] private static extern int recv(UIntPtr s, byte[] bytes, int length, int flags);
    [DllImport("Ws2_32.dll")] private static extern int send(UIntPtr s, byte[] bytes, int length, int flags);
    [DllImport("Ws2_32.dll")] private static extern int closesocket(UIntPtr s);

    public HyperVPeerProbe(Guid serviceId, int timeoutSeconds)
    {
        if (IntPtr.Size != 8) throw new PlatformNotSupportedException("Use 64-bit Windows PowerShell.");
        if (timeoutSeconds < 1 || timeoutSeconds > 120) throw new ArgumentOutOfRangeException("timeoutSeconds");
        deadlineMs = timeoutSeconds * 1000;
        IntPtr data = Marshal.AllocHGlobal(512);
        try
        {
            int result = WSAStartup(0x0202, data);
            if (result != 0) throw new Win32Exception(result, "WSAStartup");
            started = true;
            listener = socket(34, 1, 1); // AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW
            if (listener == Invalid) Fail("socket");
            Nonblocking(listener);
            Address address = new Address { Family = 34, VmId = Guid.Empty, ServiceId = serviceId };
            if (bind(listener, ref address, Marshal.SizeOf(typeof(Address))) != 0) Fail("bind");
            if (listen(listener, 1) != 0) Fail("listen");
        }
        catch { Dispose(); throw; }
        finally { Marshal.FreeHGlobal(data); }
    }

    private static void Fail(string operation)
    {
        int code = WSAGetLastError();
        throw new Win32Exception(code, operation + " failed with Winsock error " + code);
    }

    private static void Nonblocking(UIntPtr s)
    {
        uint enabled = 1;
        if (ioctlsocket(s, 0x8004667e, ref enabled) != 0) Fail("ioctlsocket");
    }

    private void Ready(UIntPtr s, bool writing)
    {
        long left = deadlineMs - clock.ElapsedMilliseconds;
        if (left <= 0) throw new TimeoutException("Socket deadline expired.");
        // Winsock x64 fd_set aligns its SOCKET array at offset 8, after fd_count.
        byte[] set = new byte[8 + 64 * 8];
        BitConverter.GetBytes(1).CopyTo(set, 0);
        BitConverter.GetBytes(s.ToUInt64()).CopyTo(set, 8);
        TimeValue timeout = new TimeValue { Seconds = (int)(left / 1000), Microseconds = (int)(left % 1000) * 1000 };
        int result = select(0, writing ? null : set, writing ? set : null, IntPtr.Zero, ref timeout);
        if (result < 0) Fail("select");
        if (result == 0) throw new TimeoutException("Socket deadline expired.");
    }

    public void ReceiveOnce(Guid expectedVmId) { ReceiveOnce(expectedVmId, false); }

    public void ReceiveOnce(Guid expectedVmId, bool signedObservation)
    {
        Ready(listener, false);
        Address remote;
        int length = Marshal.SizeOf(typeof(Address));
        peer = accept(listener, out remote, ref length);
        if (peer == Invalid) Fail("accept");
        closesocket(listener);
        listener = Invalid;
        Nonblocking(peer);
        if (length != Marshal.SizeOf(typeof(Address)) || remote.Family != 34 || remote.VmId == Guid.Empty)
            throw new InvalidOperationException("accept did not return a concrete AF_HYPERV peer VM ID.");
        PeerVmId = remote.VmId;
        if (PeerVmId != expectedVmId)
            throw new InvalidOperationException("Unexpected peer VM ID: " + PeerVmId);

        byte[] expected = Encoding.ASCII.GetBytes(signedObservation ? "mitomein-hyperv-signed-probe-v1\n" : "mitomein-hyperv-peer-v1\n");
        byte[] one = new byte[1];
        foreach (byte value in expected)
        {
            Ready(peer, false);
            int count = recv(peer, one, 1, 0);
            if (count < 0) Fail("recv");
            if (count != 1 || one[0] != value) throw new InvalidOperationException("Invalid synthetic request.");
        }
        if (signedObservation)
        {
            byte[] challenge = new byte[64];
            for (int index = 0; index < challenge.Length; index++)
            {
                Ready(peer, false);
                int count = recv(peer, one, 1, 0);
                if (count < 0) Fail("recv challenge");
                byte value = one[0];
                if (count != 1 || (!(value >= '0' && value <= '9') && !(value >= 'a' && value <= 'f')))
                    throw new InvalidOperationException("Invalid fixed-length challenge.");
                challenge[index] = value;
            }
            Challenge = Encoding.ASCII.GetString(challenge);
        }
        Ready(peer, false);
        int end = recv(peer, one, 1, 0);
        if (end < 0) Fail("recv EOF");
        if (end != 0) throw new InvalidOperationException("Trailing request bytes.");
    }

    public void Acknowledge() { Acknowledge("peer-running-observed\n"); }

    public void Acknowledge(string response)
    {
        byte[] reply = Encoding.ASCII.GetBytes(response);
        if (reply.Length > 4096) throw new InvalidOperationException("Oversized response.");
        // One-byte sends keep the bounded nonblocking send path simple.
        foreach (byte value in reply)
        {
            Ready(peer, true);
            int count = send(peer, new byte[] { value }, 1, 0);
            if (count < 0) Fail("send");
            if (count != 1) throw new InvalidOperationException("Incomplete acknowledgement.");
        }
    }

    public void Dispose()
    {
        if (peer != Invalid) { closesocket(peer); peer = Invalid; }
        if (listener != Invalid) { closesocket(listener); listener = Invalid; }
        if (started) { WSACleanup(); started = false; }
    }
}
