using System;
using System.Collections.Generic;
using System.Security.AccessControl;

// The directory and the one file made by this run, both held open from their creation.
internal sealed class TrialDirectory : ITrialDirectory
{
    // Protected, so nothing is inherited. Users may read and run, as elsewhere in Program Files:
    // the service account gets its access that way.
    private const string Sddl = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";

    private readonly TrialPlacement placement;
    private readonly FileObject folder;
    private FileObject file;
    private byte[] written; // Set once the file is guarded. Only Read tells whether it is intact.

    public TrialDirectory(TrialPlacement placement, FileObject folder)
    {
        this.placement = placement;
        this.folder = folder;
    }

    public string ExecutablePath { get { return placement.DirectoryPath + "\\" + TrialPolicy.FileName; } }

    public static byte[] CreateDescriptor()
    {
        RawSecurityDescriptor descriptor = new RawSecurityDescriptor(Sddl);
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        return bytes;
    }

    public void WriteNewExecutable(byte[] content)
    {
        TrialPolicy.Require(file == null && content != null && content.Length > 0);
        byte[] copy = (byte[])content.Clone();
        placement.RequireProtectedParent();
        RequireFolder();
        TrialPolicy.Require(folder.CreateFile(TrialPolicy.FileName, CreateDescriptor(), out file) == Creation.Created);
        file.WriteContent(copy);
        // Windows does not run a file that is still open for writing.
        file.Reopen(FileObject.Guard);
        written = copy;
    }

    // Throws for whatever PlacementFacts cannot express.
    public PlacementFacts Read()
    {
        TrialPolicy.Require(written != null);
        placement.RequireProtectedParent();
        FileFacts folderFacts = RequireFolder();
        FileFacts fileFacts = file.ReadFacts();
        TrialPolicy.Require(!fileFacts.IsDirectory && fileFacts.Length == written.Length);

        IDictionary<string, ulong> entries = folder.ReadEntries();
        ulong id;
        // The name in the held directory must lead to the held file.
        // 0 and -1 are what a file system without usable 64-bit IDs reports.
        TrialPolicy.Require(entries.TryGetValue(TrialPolicy.FileName, out id)
            && id == fileFacts.Id && id != 0 && id != ulong.MaxValue);
        string[] names = new string[entries.Count];
        entries.Keys.CopyTo(names, 0);

        return new PlacementFacts {
            Names = names,
            HasLink = folderFacts.IsReparsePoint || fileFacts.IsReparsePoint || fileFacts.Links != 1,
            Content = file.ReadContent(written.Length),
            DirectoryDescriptor = ReadOwnDescriptor(folder),
            FileDescriptor = ReadOwnDescriptor(file),
        };
    }

    public void Delete()
    {
        TrialPolicy.Require(written != null);
        // Both before the first deletion, so that a refusal leaves everything in place.
        folder.Reopen(FileObject.GuardAndDelete);
        file.Reopen(FileObject.GuardAndDelete);
        TrialPolicy.RequirePlacement(Read(), written);
        file.MarkForDeletion();
        file.Dispose();
        // Fails if another open handle still keeps the file, or if a newcomer is in the directory.
        folder.MarkForDeletion();
        folder.Dispose();
    }

    private FileFacts RequireFolder()
    {
        FileFacts facts = folder.ReadFacts();
        TrialPolicy.Require(facts.IsDirectory && !facts.IsReparsePoint && folder.ReadPath() == placement.DirectoryPath);
        ReadOwnDescriptor(folder);
        return facts;
    }

    // Exactly the descriptor that was set, not merely an acceptable one.
    private static byte[] ReadOwnDescriptor(FileObject target)
    {
        byte[] bytes = target.ReadDescriptor();
        RawSecurityDescriptor actual = new RawSecurityDescriptor(bytes, 0), expected = new RawSecurityDescriptor(Sddl);
        TrialPolicy.Require(expected.Owner.Equals(actual.Owner)
            && (actual.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0
            && actual.DiscretionaryAcl != null && Encode(actual.DiscretionaryAcl) == Encode(expected.DiscretionaryAcl));
        return bytes;
    }

    private static string Encode(RawAcl acl)
    {
        byte[] bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        return Convert.ToBase64String(bytes);
    }

    public void Dispose()
    {
        if (file != null) file.Dispose();
        folder.Dispose();
    }
}
