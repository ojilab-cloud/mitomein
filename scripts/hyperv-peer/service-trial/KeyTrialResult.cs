using System.Collections.Generic;
using System.Collections.ObjectModel;

// The result of the key alone. Every outcome but these three says that a key may be left:
// NotAttempted, Passed and Failed.
internal enum KeyOutcome
{
    Unknown,         // Nothing is known, not even whether there was a key.
    NotAttempted,    // Nothing that uses a key was called.
    Passed,          // Created, signed with by the service, verified on both sides, deleted, and absent.
    Failed,          // Did not pass, and no key of this run is left.
    FailedMayRemain, // No signature was confirmed, and the key may be left.
    SignedMayRemain, // The signature was confirmed, but the key may be left.
}

internal sealed class KeyTrialResult
{
    public readonly KeyOutcome Outcome;
    // Fixed words and status codes only, for the display.
    public readonly ReadOnlyCollection<KeyValuePair<string, string>> Facts;

    public KeyTrialResult(KeyOutcome outcome, params KeyValuePair<string, string>[] facts)
    {
        Outcome = outcome;
        Facts = new List<KeyValuePair<string, string>>(facts).AsReadOnly();
    }

    public bool MayRemain
    {
        get { return Outcome != KeyOutcome.NotAttempted && Outcome != KeyOutcome.Passed && Outcome != KeyOutcome.Failed; }
    }
}
