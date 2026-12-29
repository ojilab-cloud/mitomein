using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class PipeHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    private PipeHandle() : base(true) { }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);

    protected override bool ReleaseHandle() { return CloseHandle(handle); }
}

// Overlapped transfers over one byte-mode pipe. Every wait ends when mayContinue says so, and an
// operation never outlives its call: the memory it uses is released only after it has ended.
internal static class PipeTransfer
{
    private const int IoPending = 997, IoIncomplete = 996, WaitTimeout = 258, BrokenPipe = 109, PipeConnected = 535;
    private const int Slice = 100;

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ConnectNamedPipe(PipeHandle pipe, IntPtr overlapped);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ReadFile(PipeHandle pipe, IntPtr buffer, int length, IntPtr read, IntPtr overlapped);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WriteFile(PipeHandle pipe, IntPtr buffer, int length, IntPtr written, IntPtr overlapped);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetOverlappedResultEx(PipeHandle pipe, IntPtr overlapped, out int count, int milliseconds, bool alertable);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetOverlappedResult(PipeHandle pipe, IntPtr overlapped, out int count, bool wait);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CancelIoEx(PipeHandle pipe, IntPtr overlapped);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CreateEventW(IntPtr security, bool manualReset, bool initial, IntPtr name);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public static void Connect(PipeHandle pipe, Func<bool> mayContinue)
    {
        int ignored;
        int error = Run(pipe, delegate(IntPtr overlapped) { return ConnectNamedPipe(pipe, overlapped); }, mayContinue, out ignored);
        if (error != 0 && error != PipeConnected) throw new Win32Exception(error);
    }

    /// <summary>Reads exactly length bytes.</summary>
    /// <param name="toEnd">Also requires that the other side then closes without sending more.</param>
    public static byte[] Read(PipeHandle pipe, int length, bool toEnd, Func<bool> mayContinue)
    {
        byte[] result = new byte[length];
        // One byte more than expected, so that an excess is seen.
        IntPtr buffer = Marshal.AllocHGlobal(length + 1);
        try
        {
            int total = 0;
            while (total < length || toEnd)
            {
                int count;
                int error = Run(pipe, delegate(IntPtr overlapped) {
                    return ReadFile(pipe, buffer, length + 1 - total, IntPtr.Zero, overlapped); }, mayContinue, out count);
                if (error == BrokenPipe && toEnd && total == length) break;
                if (error != 0) throw new Win32Exception(error);
                TrialExchange.Require(count >= 0 && count <= length - total);
                Marshal.Copy(buffer, result, total, count);
                total += count;
            }
            return result;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public static void Write(PipeHandle pipe, byte[] content, Func<bool> mayContinue)
    {
        IntPtr buffer = Marshal.AllocHGlobal(content.Length);
        try
        {
            Marshal.Copy(content, 0, buffer, content.Length);
            int count;
            int error = Run(pipe, delegate(IntPtr overlapped) {
                return WriteFile(pipe, buffer, content.Length, IntPtr.Zero, overlapped); }, mayContinue, out count);
            if (error != 0) throw new Win32Exception(error);
            TrialExchange.Require(count == content.Length);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    // Returns the Windows error of the operation, or throws TimeoutException once it was cancelled.
    private static int Run(PipeHandle pipe, Func<IntPtr, bool> begin, Func<bool> mayContinue, out int count)
    {
        count = 0;
        if (!mayContinue()) throw new TimeoutException();
        IntPtr overlapped = IntPtr.Zero;
        IntPtr signal = CreateEventW(IntPtr.Zero, true, false, IntPtr.Zero);
        if (signal == IntPtr.Zero) throw new Win32Exception();
        try
        {
            overlapped = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeOverlapped)));
            Marshal.StructureToPtr(new NativeOverlapped { EventHandle = signal }, overlapped, false);
            int error = begin(overlapped) ? 0 : Marshal.GetLastWin32Error();
            if (error != 0 && error != IoPending) return error;
            while (true)
            {
                if (GetOverlappedResultEx(pipe, overlapped, out count, Slice, false)) return 0;
                error = Marshal.GetLastWin32Error();
                if (error != WaitTimeout && error != IoIncomplete) return error;
                bool goOn = false;
                try { goOn = mayContinue(); }
                finally
                {
                    if (!goOn)
                    {
                        CancelIoEx(pipe, overlapped);
                        GetOverlappedResult(pipe, overlapped, out count, true);
                    }
                }
                if (!goOn) throw new TimeoutException();
            }
        }
        finally
        {
            if (overlapped != IntPtr.Zero) Marshal.FreeHGlobal(overlapped);
            CloseHandle(signal);
        }
    }
}
