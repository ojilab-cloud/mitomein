using System;

// The directory part of ITrialHost. Holds Program Files open, so that the protection that was
// read and the place where the directory is created belong to the same object.
// Must outlive the directory that it creates.
internal sealed class TrialPlacement : IDisposable
{
    private readonly FileObject parent;
    private readonly string path;

    public TrialPlacement()
    {
        string expected = FileObject.ProgramFiles();
        parent = FileObject.OpenDirectory(expected);
        try
        {
            path = parent.ReadPath();
            // A difference means that a link or a substituted drive leads somewhere else.
            TrialPolicy.Require(string.Equals(path, expected, StringComparison.OrdinalIgnoreCase));
            // Here, so that a host with another location is refused before anything is created.
            TrialPolicy.Require(path == TrialPolicy.ParentPath);
            RequireSameParent();
        }
        catch (Exception)
        {
            parent.Dispose();
            throw;
        }
    }

    public string DirectoryPath { get { return path + "\\" + TrialPolicy.DirectoryName; } }

    public Presence FindDirectory()
    {
        RequireSameParent();
        return parent.Find(TrialPolicy.DirectoryName);
    }

    public byte[] ReadParentDescriptor()
    {
        RequireSameParent();
        return parent.ReadDescriptor();
    }

    public Creation CreateDirectory(out ITrialDirectory directory)
    {
        directory = null;
        try { RequireProtectedParent(); }
        catch (Exception) { return Creation.Refused; }
        FileObject created;
        Creation result = parent.CreateDirectory(TrialPolicy.DirectoryName, TrialDirectory.CreateDescriptor(), out created);
        // No check from here on: a failure would lose the proof that the directory is ours.
        if (created != null) directory = new TrialDirectory(this, created);
        return result;
    }

    // Readable, but not writable, for the ordinary user who asked for the trial. Anything but a new
    // file is a refusal.
    public FileObject CreateReceipt()
    {
        RequireProtectedParent();
        FileObject created;
        TrialPolicy.Require(parent.CreateFile(TrialPolicy.ReceiptName, TrialDirectory.CreateDescriptor(), out created) == Creation.Created);
        return created;
    }

    // Write access to the parent would be enough to replace a protected directory in it.
    public void RequireProtectedParent() { TrialPolicy.RequireFileDescriptor(ReadParentDescriptor()); }

    private void RequireSameParent()
    {
        FileFacts facts = parent.ReadFacts();
        TrialPolicy.Require(facts.IsDirectory && !facts.IsReparsePoint && parent.ReadPath() == path);
    }

    public void Dispose() { parent.Dispose(); }
}
