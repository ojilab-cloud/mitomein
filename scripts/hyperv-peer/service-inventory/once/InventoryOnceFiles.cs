using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

// Two pre-created files for one registration. No creation, replacement, deletion, arbitrary
// message, command or query. The launcher owns provisioning and the Human's approval.
internal sealed class InventoryOnceFiles : IDisposable
{
    internal const string RequestName = "inventory.request", ResponseName = "inventory.response";
    private const string RequestHeader = "mitomein-inventory-request-v1\n";
    private const string ResponseHeader = "mitomein-inventory-response-v1\n";
    private const int Full = 0x1f01ff, Read = 0x120089, ReadWrite = 0x12019f, ReadExecute = 0x1200a9;
    private readonly List<SafeFileHandle> directories = new List<SafeFileHandle>();
    private readonly string requestText, responsePrefix;
    private FileStream request, response;
    private bool wrote, finished;
    private readonly bool manager;
    private readonly SecurityIdentifier service;
    private static readonly SecurityIdentifier Admin = new SecurityIdentifier("S-1-5-32-544");
    private static readonly SecurityIdentifier System = new SecurityIdentifier("S-1-5-18");

    [StructLayout(LayoutKind.Sequential)]
    private struct Facts
    {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out Facts facts);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFileType(SafeFileHandle file);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetDriveTypeW(string root);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetKernelObjectSecurity(SafeFileHandle file, int kind, [Out] byte[] bytes, int size, out int needed);

    internal InventoryOnceFiles(string directory, Guid vm, string nonce, bool manager)
    {
        Require(vm != Guid.Empty && nonce != null && Regex.IsMatch(nonce, @"\A[0-9a-f]{64}\z"));
        this.manager = manager;
        service = (SecurityIdentifier)new NTAccount(HyperVHostSetupPolicy.ServiceAccount).Translate(typeof(SecurityIdentifier));
        requestText = RequestHeader + nonce + "\n" + vm.ToString("D") + "\n";
        responsePrefix = ResponseHeader + nonce + "\n" + vm.ToString("D") + "\n";
        try
        {
            Require(directory != null && Regex.IsMatch(directory, @"\A[A-Za-z]:\\"));
            directory = directory.TrimEnd('\\');
            Require(string.Equals(directory, Path.GetFullPath(directory), StringComparison.Ordinal));
            string root = Path.GetPathRoot(directory);
            Require(directory.Length > root.Length && GetDriveTypeW(root) == 3); // fixed local disk
            SafeFileHandle current = Open(root, 0x20080, true);
            directories.Add(current);
            string path = root;
            foreach (string part in directory.Substring(root.Length).Split('\\'))
            {
                Require(part.Length > 0);
                path = Path.Combine(path, part);
                current = Open(path, 0x20080, true);
                directories.Add(current);
            }
            RequireDescriptor(current, Full, ReadExecute);
            request = OpenStream(Path.Combine(directory, RequestName), !manager);
            response = OpenStream(Path.Combine(directory, ResponseName), manager);
            RequireDescriptor(request.SafeFileHandle, Full, ReadWrite);
            RequireDescriptor(response.SafeFileHandle, Full, Read);
            // A service may not adopt an old response or reuse an already-written request.
            Require(response.Length == 0 && (manager || request.Length == 0));
        }
        catch { Dispose(); throw; }
    }

    private static SafeFileHandle Open(string path, uint access, bool directory, uint share = 3)
    {
        // OPEN_EXISTING, no share-delete; hold every path component and both final files.
        // OPEN_REPARSE_POINT prevents silently following the component being checked.
        SafeFileHandle handle = CreateFileW(path, access, share, IntPtr.Zero, 3,
            0x00200000u | (directory ? 0x02000000u : 0u), IntPtr.Zero);
        try
        {
            Require(handle != null && !handle.IsInvalid);
            Facts facts;
            if (!GetFileInformationByHandle(handle, out facts)) throw new Win32Exception();
            Require(GetFileType(handle) == 1 && (facts.Attributes & 0x400) == 0
                && ((facts.Attributes & 0x10) != 0) == directory && (directory || facts.Links == 1));
            return handle;
        }
        catch { if (handle != null) handle.Dispose(); throw; }
    }

    private static FileStream OpenStream(string path, bool writable)
    {
        // Only one writer can hold the file. Its counterpart opens read-only and shares write.
        SafeFileHandle handle = Open(path, writable ? 0xc0000000u : 0x80000000u, false, writable ? 1u : 3u);
        try { return new FileStream(handle, writable ? FileAccess.ReadWrite : FileAccess.Read, 256, false); }
        catch { handle.Dispose(); throw; }
    }

    private void RequireDescriptor(SafeFileHandle handle, int administratorMask, int serviceMask)
    {
        int length;
        bool read = GetKernelObjectSecurity(handle, 5 /* OWNER | DACL */, null, 0, out length);
        int error = Marshal.GetLastWin32Error();
        Require(!read && error == 122 && length > 0 && length <= 65536);
        byte[] bytes = new byte[length];
        if (!GetKernelObjectSecurity(handle, 5, bytes, bytes.Length, out length)) throw new Win32Exception();
        Require(length == bytes.Length);
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(bytes, 0);
        ControlFlags protection = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected;
        Require(Admin.Equals(descriptor.Owner) && (descriptor.ControlFlags & protection) == protection
            && descriptor.DiscretionaryAcl != null && descriptor.DiscretionaryAcl.Count == 3);
        bool system = false, admin = false, account = false;
        foreach (GenericAce entry in descriptor.DiscretionaryAcl)
        {
            CommonAce ace = entry as CommonAce;
            Require(ace != null && ace.AceQualifier == AceQualifier.AccessAllowed && ace.AceFlags == AceFlags.None
                && !ace.IsCallback && ace.OpaqueLength == 0);
            if (System.Equals(ace.SecurityIdentifier)) { Require(!system && ace.AccessMask == administratorMask); system = true; }
            else if (Admin.Equals(ace.SecurityIdentifier)) { Require(!admin && ace.AccessMask == administratorMask); admin = true; }
            else { Require(!account && service.Equals(ace.SecurityIdentifier) && ace.AccessMask == serviceMask); account = true; }
        }
        Require(system && admin && account);
    }

    internal void SendRequest()
    {
        Require(!manager);
        WriteOnce(request, requestText);
    }

    internal void WaitRequest(int seconds)
    {
        Require(manager && string.Equals(WaitRecord(request, requestText.Length, seconds), requestText, StringComparison.Ordinal));
    }

    internal void BeginResponse()
    {
        Require(manager);
        // Reserve this exchange before WMI. A crash leaves a partial response, so another
        // manager cannot accept the same directory and repeat an uncertain query.
        WriteOnce(response, responsePrefix);
    }

    internal void SendResponse(bool running)
    {
        RequireFile(response);
        Require(manager && wrote && !finished && response.Length == responsePrefix.Length);
        finished = true;
        byte[] status = Encoding.ASCII.GetBytes(running ? "Running\n" : "Refused\n");
        response.Position = responsePrefix.Length;
        response.Write(status, 0, status.Length); // append only; never replace the prefix
        response.Flush(true);
    }

    internal void WaitRunning(int seconds)
    {
        Require(!manager && string.Equals(WaitRecord(response, responsePrefix.Length + 8, seconds),
            responsePrefix + "Running\n", StringComparison.Ordinal));
    }

    private void WriteOnce(FileStream target, string text)
    {
        RequireFile(target);
        Require(!wrote && target.Length == 0);
        wrote = true; // An interrupted write must never be attempted again.
        byte[] bytes = Encoding.ASCII.GetBytes(text);
        target.Position = 0;
        target.Write(bytes, 0, bytes.Length);
        target.Flush(true);
    }

    private static string WaitRecord(FileStream source, int length, int seconds)
    {
        Require(seconds >= 1 && seconds <= 120);
        Stopwatch time = Stopwatch.StartNew();
        while (time.Elapsed < TimeSpan.FromSeconds(seconds))
        {
            long size = source.Length;
            Require(size <= length);
            if (size == length)
            {
                RequireFile(source);
                byte[] bytes = new byte[length];
                source.Position = 0;
                int used = 0;
                while (used < length)
                {
                    int read = source.Read(bytes, used, length - used);
                    Require(read > 0);
                    used += read;
                }
                Require(source.ReadByte() == -1 && source.Length == length);
                foreach (byte value in bytes) Require(value < 128);
                return Encoding.ASCII.GetString(bytes);
            }
            Thread.Sleep(25); // A partial publication is not a second request or a retry.
        }
        throw new TimeoutException("The one inventory exchange did not complete.");
    }

    private static void RequireFile(FileStream stream)
    {
        Facts facts;
        if (!GetFileInformationByHandle(stream.SafeFileHandle, out facts)) throw new Win32Exception();
        Require(GetFileType(stream.SafeFileHandle) == 1 && (facts.Attributes & (0x400 | 0x10)) == 0 && facts.Links == 1);
    }

    internal static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("The one inventory exchange was refused.");
    }

    public void Dispose()
    {
        try { if (response != null) response.Dispose(); }
        finally
        {
            try { if (request != null) request.Dispose(); }
            finally { for (int i = directories.Count - 1; i >= 0; i--) directories[i].Dispose(); }
        }
    }
}
