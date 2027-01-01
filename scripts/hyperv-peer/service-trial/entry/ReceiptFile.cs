using System;

// The one file that this program leaves on purpose. The place is fixed: neither the arguments nor
// the environment have a say in it. Made before the trial, so that a run whose details could not be
// recovered is never begun, and held without any sharing until they are written.
internal sealed class ReceiptFile : IDisposable
{
    private readonly FileObject file;

    private ReceiptFile(FileObject file) { this.file = file; }

    // Refuses if the name is taken: an earlier receipt is neither overwritten nor mistaken for ours.
    public static ReceiptFile Create()
    {
        using (TrialPlacement placement = new TrialPlacement()) return new ReceiptFile(placement.CreateReceipt());
    }

    // Changes neither the result nor the exit code. Without a complete receipt the reader says so.
    public void TryWrite(int exitCode, KeyTrialResult key)
    {
        try { file.WriteContent(TrialReceipt.Write(exitCode, key)); }
        catch (Exception) { }
    }

    public void Dispose() { file.Dispose(); }
}
