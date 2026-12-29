using System;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Principal;

// The protected directory that holds this program and the artifact, and nothing else.
// Held open without delete sharing until the artifact is in memory. Nothing in it is ever changed.
internal sealed class RunDirectory : IDisposable
{
    private const string DirectoryName = "MitomeinHyperVTrialLaunch";
    private const string ManagerName = "TrialManager.exe", PayloadName = "TrialPayload.exe";
    private const int MaximumPayload = 1024 * 1024;

    private readonly FileObject folder;
    private readonly IDictionary<string, ulong> entries;
    public readonly string Path;

    // Next to the directory of the trial, in the parent whose protection the flow confirms.
    private static string FixedPath { get { return TrialPolicy.ParentPath + "\\" + DirectoryName; } }

    private RunDirectory(FileObject folder)
    {
        this.folder = folder;
        Path = FixedPath;
        TrialPolicy.Require(folder.ReadPath() == Path);
        TrialPolicy.Require(StartConditions.SamePath(StartConditions.ProgramPath(), Path + "\\" + ManagerName)
            && StartConditions.SamePath(StartConditions.CurrentDirectory(), Path));
        FileFacts facts = folder.ReadFacts();
        TrialPolicy.Require(facts.IsDirectory && !facts.IsReparsePoint);
        RequireProtection(folder);
        // A library or a configuration file here could change what this program does.
        entries = folder.ReadEntries();
        TrialPolicy.Require(entries.Count == 2 && entries.ContainsKey(ManagerName) && entries.ContainsKey(PayloadName));
        OpenFile(ManagerName).Dispose();
    }

    public static RunDirectory Open()
    {
        FileObject folder = FileObject.OpenDirectory(FixedPath);
        try { return new RunDirectory(folder); }
        catch (Exception)
        {
            folder.Dispose();
            throw;
        }
    }

    // Says nothing about whether the content is the approved one.
    public byte[] ReadPayload()
    {
        using (FileObject file = OpenFile(PayloadName))
        {
            long length = file.ReadFacts().Length;
            TrialPolicy.Require(length > 0 && length <= MaximumPayload);
            return file.ReadContent((int)length);
        }
    }

    private FileObject OpenFile(string name)
    {
        // Despite its name it opens files as well, for reading and without following a link.
        // It shares reading, because whoever started the manager keeps both files open for reading.
        FileObject file = FileObject.OpenDirectory(Path + "\\" + name);
        try
        {
            FileFacts facts = file.ReadFacts();
            TrialPolicy.Require(!facts.IsDirectory && !facts.IsReparsePoint && facts.Links == 1
                && facts.Id == entries[name] && facts.Id != 0 && facts.Id != ulong.MaxValue);
            RequireProtection(file);
            return file;
        }
        catch (Exception)
        {
            file.Dispose();
            throw;
        }
    }

    // TrialPolicy also accepts TrustedInstaller as the owner, as the parent needs. What was made
    // for this trial has no reason to belong to it.
    private static void RequireProtection(FileObject target)
    {
        byte[] descriptor = target.ReadDescriptor();
        TrialPolicy.RequireFileDescriptor(descriptor);
        SecurityIdentifier owner = new RawSecurityDescriptor(descriptor, 0).Owner;
        TrialPolicy.Require(owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || owner.IsWellKnown(WellKnownSidType.LocalSystemSid));
    }

    public void Dispose() { folder.Dispose(); }
}
