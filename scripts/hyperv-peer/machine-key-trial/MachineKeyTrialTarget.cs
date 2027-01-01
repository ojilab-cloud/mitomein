// The contract between the administrator side and the service side of this trial. The service side
// compiles this file alone, and so gains no API that creates or deletes a key.
internal static class MachineKeyTrialTarget
{
    // Made for this trial only. Never the operational key name, and never reused for a second trial.
    public const string KeyName = "Mitomein.Trial.MachineKey.56c963c5-9265-43ab-9d53-6b2ef209d3cc";
    public const string ServiceName = "MitomeinHyperVTrial418dc0f1";
    // Computed from ServiceName, and equal to what "sc showsid" printed on the target Windows.
    public const string ServiceSid = "S-1-5-80-2544159242-1199228935-1245548016-2476506506-1423743820";
}

// What came of lending the key to the service, as judged by the administrator side.
internal enum ServiceKeyVerdict
{
    // Communication had begun, and it is not known that the service has released the key: a timeout,
    // a lost or an unreadable result. The key is then not deleted.
    Unknown,
    // With a handle that the service opened itself, every property, the descriptor and the
    // fingerprint matched before the fixed test signature. Both sides verified the signature, the
    // administrator side with the point from the creating handle, and the signing handle is closed.
    Passed,
    // The name led to a key with another fingerprint. The key is then not deleted.
    DifferentKey,
    // A definite refusal, and the service holds no handle to the key: it closed the handle, has
    // stopped, or never started.
    Failed,
}
