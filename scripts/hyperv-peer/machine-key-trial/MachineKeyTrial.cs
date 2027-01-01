using System;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

// Creates the one trial key, checks it, lends it to one test and deletes it. Deletion goes through
// the handle that created the key, never through a name. There is no signing API here, and no input
// for a key name, a SID or a handle.
internal sealed class MachineKeyTrial
{
    private const int Silent = 0x40, Machine = 0x20, OwnerGroupDacl = 1 | 2 | 4, Persist = unchecked((int)0x80000000);
    private const int KeyExists = unchecked((int)0x8009000F), KeyNotFound = unchecked((int)0x80090016);
    private const int NoPermission = unchecked((int)0x80090010), AccessDenied = unchecked((int)0x80070005);
    private const uint Hardware = 1, Software = 2, SignOnly = 2, Tpm20 = 2;
    private const int MaximumProperty = 1024, PublicBlobLength = 72;

    private KeyTrialStage stage = KeyTrialStage.Caller;
    private KeyTrialStage? failedStage;
    private string failedCheck, refusedDescriptor;
    private int failedStatus;
    private KeyReopen reopen = KeyReopen.NotAttempted;
    private ServiceKeyVerdict service = ServiceKeyVerdict.Unknown;
    private bool createAttempted, useStarted, mayRemain, releaseFailed;
    private int? reopenStatus, deleteStatus, absenceStatus;

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(out ObjectHandle provider, string name, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptCreatePersistedKey(ObjectHandle provider, out ObjectHandle key, string algorithm, string name, int legacy, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenKey(ObjectHandle provider, out ObjectHandle key, string name, int legacy, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptSetProperty(ObjectHandle handle, string name, byte[] value, int length, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptGetProperty(ObjectHandle handle, string name, [Out] byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptExportKey(ObjectHandle key, IntPtr exportKey, string type, IntPtr parameters, [Out] byte[] output, int length, out int written, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFinalizeKey(ObjectHandle key, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptDeleteKey(ObjectHandle key, int flags);
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFreeObject(IntPtr handle);
    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsi_GetDeviceInfo(uint size, ref HyperVHostKeyInspection.TpmDeviceInfo info);

    private sealed class ObjectHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public bool ReleaseFailed { get; private set; }
        public ObjectHandle() : base(true) { }
        protected override bool ReleaseHandle()
        {
            ReleaseFailed = NCryptFreeObject(handle) != 0;
            return !ReleaseFailed;
        }
    }

    private sealed class RefusedException : Exception
    {
        public readonly string Check;
        public readonly int Status;
        public RefusedException(string check, int status) { Check = check; Status = status; }
    }

    private MachineKeyTrial() { }

    /// <summary>Runs the whole trial once in the calling, already elevated process.</summary>
    /// <param name="use">Called at most once, and only after every check passed on the creating
    /// handle and a second handle agreed or was plainly denied. Receives the lowercase hex SHA-256 of
    /// the public point for the service, and a copy of the point itself, 0x04 then X then Y, to verify
    /// the answer of the service with. Throwing counts as Unknown, so a failure before the service
    /// was started must be returned as Failed.</param>
    public static MachineKeyTrialReport Run(Func<string, byte[], ServiceKeyVerdict> use)
    {
        if (use == null) throw new ArgumentNullException("use");
        MachineKeyTrial trial = new MachineKeyTrial();
        trial.Try(delegate { trial.CreateAndUse(use); });
        return new MachineKeyTrialReport(trial.failedStage ?? KeyTrialStage.Completed, trial.failedCheck, trial.failedStatus,
            trial.reopen, trial.useStarted, trial.service, trial.createAttempted, trial.mayRemain, trial.reopenStatus, trial.deleteStatus,
            trial.absenceStatus, trial.refusedDescriptor, trial.releaseFailed);
    }

    // Only the first failure is reported; a later one never hides it.
    private void Try(Action step)
    {
        try { step(); }
        catch (Exception error)
        {
            if (failedStage.HasValue) return;
            RefusedException refused = error as RefusedException;
            failedStage = stage;
            failedCheck = refused == null ? "exception" : refused.Check;
            failedStatus = refused == null ? 0 : refused.Status;
        }
    }

    private void CreateAndUse(Func<string, byte[], ServiceKeyVerdict> use)
    {
        Require(ElevatedCaller.IsAllowed(), "caller", 0);
        byte[] descriptor = HyperVHostSetupPolicy.CreateCandidateKeyDescriptor(MachineKeyTrialTarget.ServiceSid);

        stage = KeyTrialStage.Provider;
        ObjectHandle provider = OpenProvider();
        try
        {
            RequireDword(provider, "Security Descr Support", 1);
            Require((ReadDword(provider, "Impl Type") & (Hardware | Software)) == Hardware, "Impl Type", 0);
            RequireLocalTpm();

            stage = KeyTrialStage.Create;
            createAttempted = mayRemain = true;
            ObjectHandle key;
            // Without the overwrite flag an existing key makes this fail and stays untouched.
            int status = NCryptCreatePersistedKey(provider, out key, "ECDSA_P256", MachineKeyTrialTarget.KeyName, 0, Machine | Silent);
            try
            {
                if (status == KeyExists) mayRemain = false;
                Require(status == 0 && !key.IsInvalid, "create", status);
                Protect(key, descriptor);

                stage = KeyTrialStage.Finalize;
                status = NCryptFinalizeKey(key, Silent);
                // From here on the handle is known to stand for a key that this run stored. Before,
                // deleting could hit whatever else answers to the name.
                Require(status == 0, "finalize", status);
                Try(delegate { CheckAndUse(key, use); });
                if (MayDelete()) Try(delegate { Delete(key); });
            }
            finally { Close(key); }
        }
        finally { Close(provider); }
    }

    // Not while another key may answer to the name, nor while the service may still hold ours.
    private bool MayDelete()
    {
        return reopen != KeyReopen.Different
            && (!useStarted || service == ServiceKeyVerdict.Passed || service == ServiceKeyVerdict.Failed);
    }

    private void Protect(ObjectHandle key, byte[] descriptor)
    {
        stage = KeyTrialStage.Protect;
        SetProperty(key, "Export Policy", BitConverter.GetBytes(0u), Persist | Silent);
        SetProperty(key, "Key Usage", BitConverter.GetBytes(SignOnly), Persist | Silent);
        // The flags whose effect on an unfinished PCP key was observed in docs/evidence/hyperv-peer/pre-finalize.md.
        SetProperty(key, "Security Descr", descriptor, OwnerGroupDacl | Silent);
        RequireProtection(key);
    }

    private void CheckAndUse(ObjectHandle key, Func<string, byte[], ServiceKeyVerdict> use)
    {
        stage = KeyTrialStage.Inspect;
        PublicPoint created = new PublicPoint(key);
        string tpmName = ReadTpmName(key);
        RequireStoredProtection(key);

        stage = KeyTrialStage.Reopen;
        CompareReopened(created, tpmName);

        stage = KeyTrialStage.Use;
        useStarted = true;
        service = use(created.Fingerprint, created.CopyPoint());
        Require(service == ServiceKeyVerdict.Passed, "service", 0);
    }

    // A new provider handle, so that nothing cached with the creating handles can answer. A plain
    // denial of the open is no failure: the descriptor grants this caller nothing, and the service
    // must confirm the key anyway. A denial of anything later is a failure.
    private void CompareReopened(PublicPoint created, string tpmName)
    {
        reopen = KeyReopen.Failed;
        ObjectHandle provider = OpenProvider();
        try
        {
            ObjectHandle key;
            int status = NCryptOpenKey(provider, out key, MachineKeyTrialTarget.KeyName, 0, Machine | Silent);
            try
            {
                reopenStatus = status;
                if (key.IsInvalid && (status == NoPermission || status == AccessDenied))
                {
                    reopen = KeyReopen.Denied;
                    return;
                }
                Require(status == 0 && !key.IsInvalid, "reopen", status);
                // A different public point already forbids deletion. Do not let a failed
                // TPM Name read hide that observation.
                bool same = new PublicPoint(key).Fingerprint == created.Fingerprint && ReadTpmName(key) == tpmName;
                reopen = same ? KeyReopen.Altered : KeyReopen.Different;
                Require(same, "identity", 0);
                RequireStoredProtection(key);
                reopen = KeyReopen.Same;
            }
            finally { Close(key); }
        }
        finally { Close(provider); }
    }

    // One attempt. A key that may remain is left to a person.
    private void Delete(ObjectHandle key)
    {
        stage = KeyTrialStage.Delete;
        int status = NCryptDeleteKey(key, Silent);
        deleteStatus = status;
        Require(status == 0, "delete", status);
        // A successful deletion has also freed the handle.
        key.SetHandleAsInvalid();

        ObjectHandle provider = OpenProvider();
        try
        {
            ObjectHandle found;
            status = NCryptOpenKey(provider, out found, MachineKeyTrialTarget.KeyName, 0, Machine | Silent);
            Close(found);
            absenceStatus = status;
            Require(status == KeyNotFound, "absence", status);
            mayRemain = false;
        }
        finally { Close(provider); }
    }

    private void Close(ObjectHandle handle)
    {
        handle.Dispose();
        releaseFailed |= handle.ReleaseFailed;
    }

    // Which key a handle stands for, as told by the provider.
    private sealed class PublicPoint
    {
        private const int PointOffset = 8;
        public readonly string Fingerprint;
        private readonly byte[] point = new byte[1 + PublicBlobLength - PointOffset];

        public PublicPoint(ObjectHandle key)
        {
            byte[] blob = new byte[PublicBlobLength];
            int written;
            int status = NCryptExportKey(key, IntPtr.Zero, "ECCPUBLICBLOB", IntPtr.Zero, blob, blob.Length, out written, Silent);
            Require(status == 0 && written == blob.Length, "public key", status);
            try { Fingerprint = HyperVHostKeyInspection.FingerprintFromBlob(blob); }
            catch (ArgumentException) { throw new RefusedException("public key", 0); }
            point[0] = 4;
            Buffer.BlockCopy(blob, PointOffset, point, 1, point.Length - 1);
        }

        public byte[] CopyPoint() { return (byte[])point.Clone(); }
    }

    private static string ReadTpmName(ObjectHandle key)
    {
        // This trial accepts SHA-256 Names only (algorithm ID 0x000B followed by the digest).
        byte[] name = ReadProperty(key, "PCP_TPM2BNAME", 0);
        Require(name.Length == 34 && name[0] == 0 && name[1] == 0x0b, "PCP_TPM2BNAME", 0);
        return Convert.ToBase64String(name);
    }

    private void RequireStoredProtection(ObjectHandle key)
    {
        RequireDword(key, "Key Type", Machine);
        RequireProtection(key);
    }

    private void RequireProtection(ObjectHandle key)
    {
        RequireDword(key, "Export Policy", 0);
        RequireDword(key, "Key Usage", SignOnly);
        byte[] descriptor = ReadProperty(key, "Security Descr", OwnerGroupDacl);
        try { HyperVHostSetupPolicy.RequireCandidateKeyDescriptor(MachineKeyTrialTarget.ServiceSid, descriptor); }
        catch (Exception)
        {
            refusedDescriptor = Describe(descriptor);
            throw new RefusedException("Security Descr", 0);
        }
    }

    // Enough to tell a mapped access mask from a wrong trustee without naming any other account.
    private static string Describe(byte[] bytes)
    {
        try
        {
            RawSecurityDescriptor descriptor = new RawSecurityDescriptor(bytes, 0);
            string text = "control=0x" + ((int)descriptor.ControlFlags).ToString("X4", CultureInfo.InvariantCulture)
                + " ownerSystem=" + IsSid(descriptor.Owner, "S-1-5-18") + " groupSystem=" + IsSid(descriptor.Group, "S-1-5-18");
            if (descriptor.DiscretionaryAcl == null) return text + " dacl=null";
            text += " aces=" + descriptor.DiscretionaryAcl.Count.ToString(CultureInfo.InvariantCulture);
            foreach (GenericAce entry in descriptor.DiscretionaryAcl)
            {
                KnownAce ace = entry as KnownAce;
                text += ace == null ? " other" : " " + ace.AceType + ":0x" + ace.AccessMask.ToString("X8", CultureInfo.InvariantCulture)
                    + ":service=" + IsSid(ace.SecurityIdentifier, MachineKeyTrialTarget.ServiceSid);
            }
            return text;
        }
        catch (Exception) { return "malformed"; }
    }

    private static bool IsSid(System.Security.Principal.SecurityIdentifier sid, string value)
    {
        return sid != null && sid.Value == value;
    }

    private static ObjectHandle OpenProvider()
    {
        ObjectHandle provider;
        int status = NCryptOpenStorageProvider(out provider, HyperVHostKeyInspection.ProviderName, 0);
        Require(status == 0 && !provider.IsInvalid, "provider", status);
        return provider;
    }

    // About the local device, not about the key: no API ties the two together.
    private static void RequireLocalTpm()
    {
        HyperVHostKeyInspection.TpmDeviceInfo device = new HyperVHostKeyInspection.TpmDeviceInfo { StructVersion = Tpm20 };
        uint status = Tbsi_GetDeviceInfo((uint)Marshal.SizeOf(typeof(HyperVHostKeyInspection.TpmDeviceInfo)), ref device);
        Require(status == 0 && device.TpmVersion == Tpm20, "TPM", unchecked((int)status));
    }

    private static void SetProperty(ObjectHandle key, string name, byte[] value, int flags)
    {
        int status = NCryptSetProperty(key, name, value, value.Length, flags);
        Require(status == 0, name, status);
    }

    private static void RequireDword(ObjectHandle handle, string name, uint expected)
    {
        Require(ReadDword(handle, name) == expected, name, 0);
    }

    private static uint ReadDword(ObjectHandle handle, string name)
    {
        byte[] value = ReadProperty(handle, name, 0);
        Require(value.Length == 4, name, 0);
        return BitConverter.ToUInt32(value, 0);
    }

    private static byte[] ReadProperty(ObjectHandle handle, string name, int flags)
    {
        byte[] value = new byte[MaximumProperty];
        int written;
        int status = NCryptGetProperty(handle, name, value, value.Length, out written, flags | Silent);
        Require(status == 0 && written > 0 && written <= value.Length, name, status);
        Array.Resize(ref value, written);
        return value;
    }

    private static void Require(bool condition, string check, int status)
    {
        if (!condition) throw new RefusedException(check, status);
    }
}
