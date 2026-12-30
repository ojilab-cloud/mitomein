using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

// See docs/verification/hyperv-peer/service-trial.html#probe-result-reading.
// The values are printed as numbers. 7 was the reopening of the
// directory, which is gone. It stays unused, so that earlier results keep their meaning.
internal enum ProbeStage
{
    None = 0, OpenParent = 1, CreateFolder = 2, CreateFile = 3, WriteFile = 4, HoldForReading = 5, CheckBefore = 6,
    ReopenFile = 8, CheckAfter = 9, MarkFile = 10, MarkFolder = 11, ConfirmAbsence = 12, Completed = 13,
}

// Repeats the removal of TrialDirectory once, with the unchanged FileObject, on a new directory
// and file of its own. Takes no input. After a failure it only closes its handles: whatever is
// left stays.
internal static class RemovalProbe
{
    public const int Succeeded = 0, Failed = 1, NothingCreated = 2;
    private const uint FixedDrive = 3, NoAttributes = 0xFFFFFFFF, DirectoryAttribute = 0x10, ReparseAttribute = 0x400;

    private static int Main(string[] arguments)
    {
        try
        {
            using (WindowsIdentity user = WindowsIdentity.GetCurrent())
                TrialPolicy.Require(arguments.Length == 0
                    && !new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator));
        }
        catch (Exception)
        {
            Console.Error.WriteLine("refused");
            return NothingCreated;
        }
        // Not from TEMP or TMP, which whoever starts this could point anywhere.
        return Run(Console.Out, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify));
    }

    public static int Run(TextWriter output, string localApplicationData)
    {
        FileObject parent = null;
        try
        {
            string path;
            int detail = 0;
            try
            {
                path = OpenTemp(localApplicationData, out parent, ref detail);
            }
            catch (Exception problem)
            {
                Report(output, ProbeStage.OpenParent, detail, Number(problem), Presence.Unknown);
                return NothingCreated;
            }

            byte[] random = new byte[16];
            using (RandomNumberGenerator source = RandomNumberGenerator.Create()) source.GetBytes(random);
            string name = "MitomeinRemovalProbe-" + BitConverter.ToString(random).Replace("-", "");
            // Before the creation, so that nothing can be left without its name being known.
            output.WriteLine("directory={0}", name);
            output.Flush();
            RemovalAttempt attempt = new RemovalAttempt(parent, path, name);
            attempt.Run();
            Report(output, attempt.Stage, attempt.Detail, attempt.Error, attempt.Remains);
            if (attempt.Stage == ProbeStage.Completed) return Succeeded;
            return attempt.MayRemain ? Failed : NothingCreated;
        }
        finally { if (parent != null) parent.Dispose(); }
    }

    // Everything that can be judged without a handle comes before the handle.
    private static string OpenTemp(string root, out FileObject parent, ref int detail)
    {
        parent = null;
        detail = 1;
        TrialPolicy.Require(root != null && root.Length > 3 && (char)(root[0] | 0x20) >= 'a' && (char)(root[0] | 0x20) <= 'z'
            && root[1] == ':' && root[2] == '\\' && root[3] != '\\');
        string path = root + @"\Temp";
        detail = 2;
        TrialPolicy.Require(GetDriveTypeW(path.Substring(0, 3)) == FixedDrive);
        detail = 3;
        uint attributes = GetFileAttributesW(path);
        if (attributes == NoAttributes) throw new Win32Exception();
        TrialPolicy.Require((attributes & (DirectoryAttribute | ReparseAttribute)) == DirectoryAttribute);
        detail = 4;
        parent = FileObject.OpenDirectory(path);
        // Again on the handle, because the name may lead elsewhere by now.
        detail = 5;
        FileFacts facts = parent.ReadFacts();
        TrialPolicy.Require(facts.IsDirectory && !facts.IsReparsePoint);
        // A difference means that a link or a substituted drive leads somewhere else.
        detail = 6;
        string actual = parent.ReadPath();
        TrialPolicy.Require(string.Equals(actual, path, StringComparison.OrdinalIgnoreCase));
        return actual;
    }

    private static void Report(TextWriter output, ProbeStage stage, int detail, int error, Presence remains)
    {
        output.WriteLine("stage={0} detail={1} error={2} remains={3}", (int)stage, detail, error, (int)remains);
        output.Flush();
    }

    // A Win32 error is never negative. -1: a condition is not met. -2: anything else.
    public static int Number(Exception problem)
    {
        Win32Exception native = problem as Win32Exception;
        return native != null ? native.NativeErrorCode : problem is InvalidOperationException ? -1 : -2;
    }

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);
    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFileAttributesW(string path);
}

internal sealed class RemovalAttempt
{
    private const string FileName = "probe.txt";
    // Protected like the directory of the trial. The owner stands for the user who runs this.
    private const string Sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-3-4)";
    private static readonly byte[] Content = Encoding.ASCII.GetBytes("Mitomein removal probe. Not a program.\r\n");

    private readonly FileObject parent;
    private readonly string name, path;
    private FileObject folder, file;
    private ulong folderId, fileId;

    public ProbeStage Stage { get; private set; }
    public int Detail { get; private set; }
    public int Error { get; private set; }
    public Presence Remains { get; private set; }
    public bool MayRemain { get; private set; }

    public RemovalAttempt(FileObject parent, string parentPath, string name)
    {
        this.parent = parent;
        this.name = name;
        path = parentPath + "\\" + name;
    }

    public void Run()
    {
        bool removed = false;
        try
        {
            Remove();
            removed = true;
        }
        catch (Exception problem) { Error = RemovalProbe.Number(problem); }
        finally
        {
            if (file != null) file.Dispose();
            if (folder != null) folder.Dispose();
        }

        if (removed) Enter(ProbeStage.ConfirmAbsence);
        try { Remains = parent.Find(name); }
        catch (Exception) { Remains = Presence.Unknown; }
        if (!removed) return;
        // The one look at the name decides: neither Unknown nor Present is a success.
        if (Remains == Presence.Absent) Stage = ProbeStage.Completed;
        else Error = -1;
    }

    private void Remove()
    {
        Stage = ProbeStage.CreateFolder;
        Creation result = parent.CreateDirectory(name, CreateDescriptor(), out folder);
        MayRemain = result == Creation.Created || result == Creation.Unknown;
        Detail = (int)result;
        TrialPolicy.Require(result == Creation.Created);
        folderId = ReadUsableId(folder);

        Stage = ProbeStage.CreateFile;
        result = folder.CreateFile(FileName, CreateDescriptor(), out file);
        Detail = (int)result;
        TrialPolicy.Require(result == Creation.Created);
        fileId = ReadUsableId(file);

        Enter(ProbeStage.WriteFile);
        file.WriteContent(Content);
        Enter(ProbeStage.HoldForReading);
        Exchange(file, FileObject.Guard);
        Enter(ProbeStage.CheckBefore);
        CheckAll();

        // From here on in the order of TrialDirectory.Delete.
        Enter(ProbeStage.ReopenFile);
        Exchange(file, FileObject.GuardAndDelete);
        Enter(ProbeStage.CheckAfter);
        CheckAll();
        Enter(ProbeStage.MarkFile);
        file.MarkForDeletion();
        file.Dispose();
        Enter(ProbeStage.MarkFolder);
        folder.MarkForDeletion();
        folder.Dispose();
    }

    private void Enter(ProbeStage next)
    {
        Stage = next;
        Detail = 0;
    }

    // Guesses which ReOpenFile call of Reopen failed. After the first one the object is only held
    // for its attributes, which is not enough to read the descriptor. But that reading may also
    // fail for a reason of its own, so only 1 shows that the original handle is still in place.
    private void Exchange(FileObject target, uint access)
    {
        try { target.Reopen(access); }
        catch (Exception)
        {
            try
            {
                target.ReadDescriptor();
                Detail = 1;
            }
            catch (Exception) { Detail = 2; }
            throw;
        }
    }

    // 0 and -1 are what a file system without usable 64-bit IDs reports.
    private static ulong ReadUsableId(FileObject target)
    {
        ulong id = target.ReadFacts().Id;
        TrialPolicy.Require(id != 0 && id != ulong.MaxValue);
        return id;
    }

    private void CheckAll()
    {
        Detail = 1;
        FileFacts facts = folder.ReadFacts();
        TrialPolicy.Require(facts.IsDirectory && !facts.IsReparsePoint && facts.Id == folderId);
        Detail = 2;
        TrialPolicy.Require(folder.ReadPath() == path);
        Detail = 3;
        RequireOwnDescriptor(folder);
        Detail = 4;
        facts = file.ReadFacts();
        TrialPolicy.Require(!facts.IsDirectory && !facts.IsReparsePoint && facts.Links == 1
            && facts.Length == Content.Length && facts.Id == fileId);
        Detail = 5;
        IDictionary<string, ulong> entries = folder.ReadEntries();
        ulong id;
        TrialPolicy.Require(entries.Count == 1 && entries.TryGetValue(FileName, out id) && id == fileId);
        Detail = 6;
        TrialPolicy.Require(Convert.ToBase64String(file.ReadContent(Content.Length)) == Convert.ToBase64String(Content));
        Detail = 7;
        RequireOwnDescriptor(file);
    }

    private static byte[] CreateDescriptor()
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(Sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private static void RequireOwnDescriptor(FileObject target)
    {
        RawSecurityDescriptor actual = new RawSecurityDescriptor(target.ReadDescriptor(), 0);
        TrialPolicy.Require((actual.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0
            && actual.DiscretionaryAcl != null
            && Encode(actual.DiscretionaryAcl) == Encode(new RawSecurityDescriptor(Sddl).DiscretionaryAcl));
    }

    private static string Encode(RawAcl acl)
    {
        byte[] bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        return Convert.ToBase64String(bytes);
    }
}
