using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

// Unconnected prototype. The service registration that permits guests to connect
// is an administrator decision and is neither checked nor created here.
internal sealed class RegistrationConnectionException : Exception
{
    internal GuestRegistrationOutcome Outcome { get; private set; }
    internal RegistrationConnectionException(GuestRegistrationOutcome outcome) { Outcome = outcome; }
}

/// <summary>AF_HYPERV listener for registration connections, used by one thread.</summary>
public sealed class HyperVRegistrationListener : IDisposable
{
    private readonly Winsock.Handle listener;
    private readonly int connectionMilliseconds;

    /// <param name="port">Linux VSOCK port chosen in trusted service configuration.</param>
    /// <param name="connectionSeconds">Total budget of one accepted connection.</param>
    public HyperVRegistrationListener(int port, int connectionSeconds)
    {
        if (IntPtr.Size != 8) throw new PlatformNotSupportedException("A 64-bit process is required.");
        if (port < 49152 || port > 65535) throw new ArgumentOutOfRangeException("port");
        if (connectionSeconds < 1 || connectionSeconds > 120) throw new ArgumentOutOfRangeException("connectionSeconds");
        connectionMilliseconds = connectionSeconds * 1000;
        listener = Winsock.Listen(new Guid(port, unchecked((short)0xfacb), 0x11e6, 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3));
    }

    /// <summary>Waits for a connection with a concrete peer VM ID. Others are closed unread.</summary>
    /// <exception cref="OperationCanceledException">The service is stopping.</exception>
    /// <exception cref="Win32Exception">The listener failed, or the failure cannot be tied to
    /// one connection. The caller must stop instead of accepting again.</exception>
    public HyperVRegistrationPeer Accept(CancellationToken stop)
    {
        while (true)
        {
            stop.ThrowIfCancellationRequested();
            if (!Winsock.Ready(listener, false, Winsock.StopCheckMilliseconds)) continue;
            Guid vmId;
            Winsock.Handle connection = Winsock.Accept(listener, out vmId);
            if (connection == null)
            {
                // select may stay ready after a failed accept, so an immediate retry could spin.
                stop.WaitHandle.WaitOne(Winsock.StopCheckMilliseconds);
                continue;
            }
            if (vmId != Guid.Empty) return new HyperVRegistrationPeer(connection, vmId, connectionMilliseconds, stop);
            connection.Dispose();
        }
    }

    public void Dispose() { listener.Dispose(); }
}

/// <summary>One accepted connection. Only the listener creates it, so VmId always
/// comes from accept and cannot be supplied by a guest or a caller.</summary>
public sealed class HyperVRegistrationPeer : IDisposable
{
    private readonly Winsock.Handle connection;
    private readonly int milliseconds;
    private readonly CancellationToken stop;
    private readonly Stopwatch elapsed = Stopwatch.StartNew();
    public Guid VmId { get; private set; }

    internal HyperVRegistrationPeer(Winsock.Handle connection, Guid vmId, int milliseconds, CancellationToken stop)
    {
        this.connection = connection;
        this.milliseconds = milliseconds;
        this.stop = stop;
        VmId = vmId;
    }

    internal int RequireLive()
    {
        if (stop.IsCancellationRequested) throw new RegistrationConnectionException(GuestRegistrationOutcome.Stopped);
        long left = milliseconds - elapsed.ElapsedMilliseconds;
        if (left <= 0) throw new RegistrationConnectionException(GuestRegistrationOutcome.TimedOut);
        return (int)left;
    }

    /// <summary>Returns at least one byte, or zero when the guest finished sending.</summary>
    internal int Receive(byte[] buffer, int offset, int count) { return Transfer(buffer, offset, count, false); }

    internal void Send(byte[] buffer)
    {
        for (int sent = 0; sent < buffer.Length;)
        {
            int count = Transfer(buffer, sent, buffer.Length - sent, true);
            if (count == 0) throw new RegistrationConnectionException(GuestRegistrationOutcome.Disconnected);
            sent += count;
        }
    }

    private int Transfer(byte[] buffer, int offset, int count, bool writing)
    {
        while (true)
        {
            // Short waits observe a stop without closing a socket another thread is using.
            if (!Winsock.Ready(connection, writing, Math.Min(RequireLive(), Winsock.StopCheckMilliseconds))) continue;
            int moved = Winsock.Transfer(connection, buffer, offset, count, writing);
            if (moved >= 0) return moved;
        }
    }

    public void Dispose() { connection.Dispose(); }
}

internal static class Winsock
{
    internal const int StopCheckMilliseconds = 250;
    private const int MaximumTransfer = 4096;
    private const int WouldBlock = 10035, ConnectionAborted = 10053, ConnectionReset = 10054;

    /// <summary>Owns one socket and one WSAStartup reference; released exactly once.</summary>
    internal sealed class Handle : SafeHandle
    {
        private Handle() : base(new IntPtr(-1), true) { }
        public override bool IsInvalid { get { return handle == new IntPtr(-1); } }
        protected override bool ReleaseHandle()
        {
            bool closed = closesocket(handle) == 0;
            return WSACleanup() == 0 && closed;
        }
    }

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

    [DllImport("Ws2_32.dll")] private static extern int WSAStartup(ushort version, IntPtr data);
    [DllImport("Ws2_32.dll")] private static extern int WSACleanup();
    [DllImport("Ws2_32.dll")] private static extern int closesocket(IntPtr s);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern Handle socket(int family, int type, int protocol);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int bind(Handle s, ref Address address, int length);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int listen(Handle s, int backlog);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern Handle accept(Handle s, out Address address, ref int length);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int ioctlsocket(Handle s, uint command, ref uint value);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int select(int ignored, byte[] read, byte[] write, IntPtr error, ref TimeValue timeout);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int recv(Handle s, [Out] byte[] bytes, int length, int flags);
    [DllImport("Ws2_32.dll", SetLastError = true)] private static extern int send(Handle s, [In] byte[] bytes, int length, int flags);

    private static void Check(bool success)
    {
        if (!success) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    // accept documents only the reset. The abort is included because it describes an established
    // connection, which a listener is not. Every other code may concern the listener or the host.
    private static bool EndedConnection(int error) { return error == ConnectionAborted || error == ConnectionReset; }

    private static Handle Open(Func<Handle> open)
    {
        IntPtr data = Marshal.AllocHGlobal(512);
        try
        {
            int result = WSAStartup(0x0202, data);
            if (result != 0) throw new Win32Exception(result);
        }
        finally { Marshal.FreeHGlobal(data); }
        Handle opened = null;
        try { opened = open(); return opened; }
        finally { if (opened == null) WSACleanup(); }
    }

    private static void Nonblocking(Handle s)
    {
        uint enabled = 1;
        Check(ioctlsocket(s, 0x8004667e, ref enabled) == 0);
    }

    internal static Handle Listen(Guid serviceId)
    {
        Handle listener = Open(delegate
        {
            Handle created = socket(34, 1, 1); // AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW
            Check(!created.IsInvalid);
            return created;
        });
        try
        {
            Nonblocking(listener);
            // Zero VmId listens for every partition; the accepted address identifies the peer.
            Address address = new Address { Family = 34, ServiceId = serviceId };
            Check(bind(listener, ref address, Marshal.SizeOf(typeof(Address))) == 0);
            Check(listen(listener, 1) == 0);
            return listener;
        }
        catch { listener.Dispose(); throw; }
    }

    /// <summary>Null when the pending connection vanished. Zero VM ID when the address is unusable.</summary>
    internal static Handle Accept(Handle listener, out Guid vmId)
    {
        Address remote = new Address();
        int length = Marshal.SizeOf(typeof(Address));
        Handle connection = Open(delegate
        {
            Handle accepted = accept(listener, out remote, ref length);
            if (!accepted.IsInvalid) return accepted;
            int error = Marshal.GetLastWin32Error();
            if (error == WouldBlock || EndedConnection(error)) return null;
            throw new Win32Exception(error);
        });
        vmId = length == Marshal.SizeOf(typeof(Address)) && remote.Family == 34 ? remote.VmId : Guid.Empty;
        if (connection == null) return null;
        try { Nonblocking(connection); return connection; }
        catch (Exception failed)
        {
            connection.Dispose();
            Win32Exception error = failed as Win32Exception;
            if (error != null && EndedConnection(error.NativeErrorCode)) return null;
            throw;
        }
    }

    internal static bool Ready(Handle s, bool writing, int milliseconds)
    {
        bool held = false;
        try
        {
            s.DangerousAddRef(ref held);
            // Winsock x64 fd_set aligns its SOCKET array at offset 8, after fd_count.
            byte[] set = new byte[8 + 64 * 8];
            BitConverter.GetBytes(1).CopyTo(set, 0);
            BitConverter.GetBytes(s.DangerousGetHandle().ToInt64()).CopyTo(set, 8);
            TimeValue timeout = new TimeValue { Seconds = milliseconds / 1000, Microseconds = milliseconds % 1000 * 1000 };
            int result = select(0, writing ? null : set, writing ? set : null, IntPtr.Zero, ref timeout);
            Check(result >= 0);
            return result > 0;
        }
        finally { if (held) s.DangerousRelease(); }
    }

    /// <summary>May move fewer bytes than requested. Returns -1 when readiness was spurious.</summary>
    internal static int Transfer(Handle s, byte[] buffer, int offset, int count, bool writing)
    {
        if (offset < 0 || count < 1 || offset > buffer.Length - count) throw new ArgumentOutOfRangeException("count");
        // Winsock gets an array of exactly the stated length, so no pointer into the
        // caller's buffer is needed. The cap bounds allocation when a guest sends slowly.
        byte[] part = new byte[Math.Min(count, MaximumTransfer)];
        if (writing) Array.Copy(buffer, offset, part, 0, part.Length);
        int moved = writing ? send(s, part, part.Length, 0) : recv(s, part, part.Length, 0);
        if (moved == -1 && Marshal.GetLastWin32Error() == WouldBlock) return -1;
        if (moved >= 0 && moved <= part.Length)
        {
            if (!writing) Array.Copy(part, 0, buffer, offset, moved);
            return moved;
        }
        throw new RegistrationConnectionException(GuestRegistrationOutcome.Disconnected);
    }
}
