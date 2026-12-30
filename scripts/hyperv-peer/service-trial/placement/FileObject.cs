using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class FileFacts
{
    public bool IsDirectory { get; set; }
    public bool IsReparsePoint { get; set; }
    public uint Links { get; set; }
    public long Length { get; set; }
    public ulong Id { get; set; }
}

// One open file or directory. After the parent is opened, everything is reached through a handle:
// there is no operation here that changes or deletes something by path, or that changes an ACL.
internal sealed class FileObject : IDisposable
{
    // Reading only. The image loader and ordinary readers of a file do not share writing, and not
    // all of them share deletion, so holding either right could keep the service from starting.
    public const uint Guard = 0x00120089; // FILE_GENERIC_READ
    public const uint GuardAndDelete = Guard | 0x00010000;
    private const uint GuardAndWrite = Guard | 0x2;
    // SYNCHRONIZE | FILE_READ_ATTRIBUTES takes no part in the share check, in either direction.
    private const uint AttributesOnly = 0x00100080;

    private const uint ShareNone = 0, ShareRead = 1, ShareReadWrite = 3, ShareAll = 7;
    private const uint OpenExisting = 3, BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;
    private const uint NtOpen = 1, NtCreate = 2, NtCreated = 2;
    private const uint DirectoryOnly = 0x1, WriteThrough = 0x2, Synchronous = 0x20, FileOnly = 0x40, NtOpenReparsePoint = 0x00200000;
    private const uint NameNotFound = 0xC0000034, NameCollision = 0xC0000035;
    private const int NoMoreFiles = 18, InsufficientBuffer = 122;
    private const int OwnerAndDacl = 0x1 | 0x4;
    private const int ListCapacity = 65536, EntryHeader = 104;

    private Handle handle;

    private FileObject(Handle handle) { this.handle = handle; }

    public static string ProgramFiles()
    {
        Guid id = new Guid("905e63b6-c1bf-494e-b29c-65b732d3d21a");
        IntPtr path;
        int result = SHGetKnownFolderPath(ref id, 0, IntPtr.Zero, out path);
        try
        {
            if (result != 0) throw new Win32Exception(result);
            return Marshal.PtrToStringUni(path);
        }
        finally { Marshal.FreeCoTaskMem(path); }
    }

    // Shares writing because other software may legitimately add entries to the parent.
    public static FileObject OpenDirectory(string path)
    {
        return new FileObject(Checked(CreateFileW(path, Guard, ShareReadWrite, IntPtr.Zero, OpenExisting,
            BackupSemantics | OpenReparsePoint, IntPtr.Zero)));
    }

    // A link or a file that has the name counts as present.
    public Presence Find(string name)
    {
        Handle found;
        uint information;
        uint status = Open(name, AttributesOnly, ShareAll, NtOpen, 0, null, out found, out information);
        found.Dispose();
        if (status == 0) return Presence.Present;
        return status == NameNotFound ? Presence.Absent : Presence.Unknown;
    }

    // Holds the right to delete from the start: Windows was seen to refuse Reopen for a directory
    // made here. Whoever opens the directory itself without sharing deletion is refused meanwhile.
    public Creation CreateDirectory(string name, byte[] descriptor, out FileObject created)
    {
        return Create(name, GuardAndDelete, ShareRead, DirectoryOnly, descriptor, out created);
    }

    public Creation CreateFile(string name, byte[] descriptor, out FileObject created)
    {
        return Create(name, GuardAndWrite, ShareNone, FileOnly | WriteThrough, descriptor, out created);
    }

    // The system creates the object, applies its descriptor and returns the handle in one step,
    // so there is no moment at which something else could be opened instead.
    private Creation Create(string name, uint access, uint share, uint kind, byte[] descriptor, out FileObject created)
    {
        created = null;
        Handle opened;
        uint information;
        uint status = Open(name, access, share, NtCreate, kind, descriptor, out opened, out information);
        if (status == 0 && information == NtCreated && !opened.IsInvalid)
        {
            created = new FileObject(opened);
            return Creation.Created;
        }
        opened.Dispose();
        return status == NameCollision ? Creation.Exists : Creation.Unknown;
    }

    private uint Open(string name, uint access, uint share, uint disposition, uint kind, byte[] descriptor,
        out Handle opened, out uint information)
    {
        GCHandle text = GCHandle.Alloc(Encoding.Unicode.GetBytes(name), GCHandleType.Pinned);
        GCHandle security = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        IntPtr unicode = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
        bool referenced = false;
        try
        {
            ushort bytes = checked((ushort)(name.Length * 2));
            Marshal.StructureToPtr(new UnicodeString { Length = bytes, Capacity = bytes, Text = text.AddrOfPinnedObject() },
                unicode, false);
            handle.DangerousAddRef(ref referenced);
            ObjectAttributes target = new ObjectAttributes {
                Length = Marshal.SizeOf(typeof(ObjectAttributes)), Root = handle.DangerousGetHandle(), Name = unicode,
                Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */, Descriptor = security.AddrOfPinnedObject(),
            };
            IoStatus result;
            uint status = NtCreateFile(out opened, access, ref target, out result, IntPtr.Zero, 0x80 /* FILE_ATTRIBUTE_NORMAL */,
                share, disposition, kind | Synchronous | NtOpenReparsePoint, IntPtr.Zero, 0);
            information = status == 0 ? (uint)result.Information.ToInt64() : 0;
            return status;
        }
        finally
        {
            if (referenced) handle.DangerousRelease();
            Marshal.FreeHGlobal(unicode);
            security.Free();
            text.Free();
        }
    }

    // For files. Exchanges the rights without going through a name. The held handle would fail the
    // share check of the new one, so it has to go first and someone else can get in between: check
    // everything again afterwards. If this throws, the file may be open but no longer guarded.
    public void Reopen(uint access)
    {
        Handle anchor = Checked(ReOpenFile(handle, AttributesOnly, ShareAll, BackupSemantics | OpenReparsePoint));
        handle.Dispose();
        handle = anchor;
        handle = Checked(ReOpenFile(anchor, access, ShareRead, BackupSemantics | OpenReparsePoint));
        anchor.Dispose();
    }

    public FileFacts ReadFacts()
    {
        FileInformation value;
        Check(GetFileInformationByHandle(handle, out value));
        return new FileFacts {
            IsDirectory = (value.Attributes & 0x10) != 0, IsReparsePoint = (value.Attributes & 0x400) != 0,
            Links = value.Links, Length = (long)value.SizeHigh << 32 | value.SizeLow, Id = (ulong)value.IdHigh << 32 | value.IdLow,
        };
    }

    // Without the \\?\ prefix. Links in any parent have been resolved in this path.
    public string ReadPath()
    {
        StringBuilder path = new StringBuilder(1024);
        uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
        Check(length != 0);
        TrialPolicy.Require(length < path.Capacity && path.ToString().StartsWith(@"\\?\", StringComparison.Ordinal));
        return path.ToString(4, path.Length - 4);
    }

    public byte[] ReadDescriptor()
    {
        int length;
        TrialPolicy.Require(!GetKernelObjectSecurity(handle, OwnerAndDacl, null, 0, out length));
        Check(Marshal.GetLastWin32Error() == InsufficientBuffer);
        TrialPolicy.Require(length > 0 && length <= 65536);
        byte[] descriptor = new byte[length];
        Check(GetKernelObjectSecurity(handle, OwnerAndDacl, descriptor, length, out length));
        return descriptor;
    }

    // Names and file IDs of all entries. A directory that does not fit one buffer is refused.
    public IDictionary<string, ulong> ReadEntries()
    {
        Dictionary<string, ulong> entries = new Dictionary<string, ulong>(StringComparer.Ordinal);
        IntPtr buffer = Marshal.AllocHGlobal(ListCapacity);
        try
        {
            Check(GetFileInformationByHandleEx(handle, 11 /* FileIdBothDirectoryRestartInfo */, buffer, ListCapacity));
            int offset = 0, next;
            do
            {
                TrialPolicy.Require(offset <= ListCapacity - EntryHeader);
                next = Marshal.ReadInt32(buffer, offset);
                int bytes = Marshal.ReadInt32(buffer, offset + 60);
                TrialPolicy.Require(bytes > 0 && bytes % 2 == 0 && bytes <= ListCapacity - EntryHeader - offset
                    && (next == 0 || (next >= EntryHeader && next <= ListCapacity)));
                string name = Marshal.PtrToStringUni(new IntPtr(buffer.ToInt64() + offset + EntryHeader), bytes / 2);
                if (name != "." && name != "..") entries.Add(name, (ulong)Marshal.ReadInt64(buffer, offset + 96));
                offset += next;
            } while (next != 0);
            TrialPolicy.Require(!GetFileInformationByHandleEx(handle, 10 /* FileIdBothDirectoryInfo */, buffer, ListCapacity));
            Check(Marshal.GetLastWin32Error() == NoMoreFiles);
            return entries;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public byte[] ReadContent(int length)
    {
        byte[] content = new byte[length];
        NativeOverlapped start = new NativeOverlapped();
        int read;
        Check(ReadFile(handle, content, length, out read, ref start));
        TrialPolicy.Require(read == length);
        return content;
    }

    public void WriteContent(byte[] content)
    {
        NativeOverlapped start = new NativeOverlapped();
        int written;
        Check(WriteFile(handle, content, content.Length, out written, ref start));
        TrialPolicy.Require(written == content.Length);
        Check(FlushFileBuffers(handle));
    }

    // Takes effect when the last handle is closed. The system refuses this for a directory that
    // is not empty and for a running image.
    public void MarkForDeletion()
    {
        byte delete = 1;
        Check(SetFileInformationByHandle(handle, 4 /* FileDispositionInfo */, ref delete, 1));
    }

    public void Dispose() { handle.Dispose(); }

    private static Handle Checked(Handle opened)
    {
        Check(!opened.IsInvalid);
        return opened;
    }

    private static void Check(bool succeeded) { if (!succeeded) throw new Win32Exception(); }

    private sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public Handle() : base(true) { }
        protected override bool ReleaseHandle() { return CloseHandle(handle); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length, Capacity; public IntPtr Text; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public IntPtr Root, Name;
        public uint Attributes;
        public IntPtr Descriptor, QualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatus { public IntPtr Status, Information; }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct FileInformation
    {
        public uint Attributes;
        public long Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IdHigh, IdLow;
    }

    [DllImport("shell32.dll", ExactSpelling = true)]
    private static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);
    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern uint NtCreateFile(out Handle file, uint access, ref ObjectAttributes target, out IoStatus result,
        IntPtr allocation, uint attributes, uint share, uint disposition, uint options, IntPtr extended, uint extendedLength);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern Handle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern Handle ReOpenFile(Handle original, uint access, uint share, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr file);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetFileInformationByHandle(Handle file, out FileInformation information);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(Handle file, int kind, IntPtr buffer, int capacity);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetFileInformationByHandle(Handle file, int kind, ref byte value, int length);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(Handle file, StringBuilder path, uint capacity, uint flags);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool ReadFile(Handle file, [Out] byte[] buffer, int length, out int read, ref NativeOverlapped start);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool WriteFile(Handle file, byte[] buffer, int length, out int written, ref NativeOverlapped start);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool FlushFileBuffers(Handle file);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetKernelObjectSecurity(Handle file, int kind, [Out] byte[] descriptor, int capacity, out int length);
}
