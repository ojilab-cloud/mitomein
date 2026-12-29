using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Lists, and deletes on request, only the registration made by trial.mjs (#187).
// The RP ID is a constant used by nothing else, so other passkeys are never requested, shown or deleted.
public static class TrialPasskey
{
    private const string RpId = "mitomein-187-trial.localhost";
    private const int NotFound = unchecked((int)0x80090011); // NTE_NOT_FOUND: the list is empty.
    // webauthn.h: the platform credential functions exist from API version 4.
    private const uint RequiredApi = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct Options
    {
        public uint Version;
        [MarshalAs(UnmanagedType.LPWStr)] public string RpId;
        public int InPrivate;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Details
    {
        public uint Version;
        public uint IdLength;
        public IntPtr Id;
        public IntPtr Rp;
        public IntPtr User;
        public int Removable;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct RpInformation
    {
        public uint Version;
        [MarshalAs(UnmanagedType.LPWStr)] public string Id;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct UserInformation
    {
        public uint Version;
        public uint IdLength;
        public IntPtr Id;
    }
    private struct Entry
    {
        public string Id;
        public string User;
        public bool Removable;
    }

    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern uint WebAuthNGetApiVersionNumber();
    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNGetPlatformCredentialList(ref Options options, out IntPtr list);
    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern void WebAuthNFreePlatformCredentialList(IntPtr list);
    [DllImport("webauthn.dll", ExactSpelling = true)]
    private static extern int WebAuthNDeletePlatformCredential(uint length, byte[] id);

    private static string Encode(byte[] id)
    {
        return Convert.ToBase64String(id).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string Read(IntPtr bytes, uint length, uint limit)
    {
        if (length == 0 || length > limit || bytes == IntPtr.Zero) throw new InvalidOperationException("list=layout");
        byte[] copy = new byte[length];
        Marshal.Copy(bytes, copy, 0, copy.Length);
        return Encode(copy);
    }

    private static Entry[] List()
    {
        Options options = new Options { Version = 1, RpId = RpId };
        IntPtr list;
        int hr = WebAuthNGetPlatformCredentialList(ref options, out list);
        if (hr == NotFound) return new Entry[0];
        if (hr != 0 || list == IntPtr.Zero) throw new InvalidOperationException("list=0x" + hr.ToString("X8"));
        try
        {
            int count = Marshal.ReadInt32(list);
            if (count < 0 || count > 100) throw new InvalidOperationException("list=count");
            IntPtr items = Marshal.ReadIntPtr(list, IntPtr.Size);
            Entry[] entries = new Entry[count];
            for (int i = 0; i < count; i++)
            {
                Details item = (Details)Marshal.PtrToStructure(Marshal.ReadIntPtr(items, i * IntPtr.Size), typeof(Details));
                if (item.Version == 0 || item.Rp == IntPtr.Zero || item.User == IntPtr.Zero)
                    throw new InvalidOperationException("list=layout");
                // The filter is Windows' promise; this comparison is what keeps other passkeys out.
                RpInformation rp = (RpInformation)Marshal.PtrToStructure(item.Rp, typeof(RpInformation));
                if (!string.Equals(rp.Id, RpId, StringComparison.Ordinal)) throw new InvalidOperationException("list=otherRp");
                // trial.mjs prints the user ID before creating, so a key is recognised even if its own ID was lost.
                UserInformation user = (UserInformation)Marshal.PtrToStructure(item.User, typeof(UserInformation));
                entries[i] = new Entry
                {
                    Id = Read(item.Id, item.IdLength, 1023), User = Read(user.Id, user.IdLength, 64), Removable = item.Removable != 0
                };
            }
            return entries;
        }
        finally { WebAuthNFreePlatformCredentialList(list); }
    }

    public static int Run(string[] args)
    {
        bool delete = args.Length == 3 && args[0] == "--delete";
        if (!delete && !(args.Length == 1 && args[0] == "--list"))
        {
            Console.WriteLine("trialPasskey=usage");
            return 2;
        }
        try
        {
            uint api = WebAuthNGetApiVersionNumber();
            if (api < RequiredApi)
            {
                Console.WriteLine("trialPasskey=refused:api{0}", api);
                return 1;
            }
            Entry[] entries = List();
            if (!delete)
            {
                Console.WriteLine("trialPasskey=list api={0} count={1}", api, entries.Length);
                foreach (Entry entry in entries) Console.WriteLine("id={0} user={1} removable={2}", entry.Id, entry.User, entry.Removable);
                return 0;
            }
            // The credential ID alone cannot distinguish a different run under the same trial RP.
            if (entries.Length != 1 || !string.Equals(entries[0].Id, args[1], StringComparison.Ordinal)
                || !string.Equals(entries[0].User, args[2], StringComparison.Ordinal) || !entries[0].Removable)
            {
                Console.WriteLine("trialPasskey=refused:notTheOnlyListed count={0}", entries.Length);
                return 1;
            }
            byte[] id = Convert.FromBase64String(args[1].Replace('-', '+').Replace('_', '/').PadRight((args[1].Length + 3) / 4 * 4, '='));
            int hr = WebAuthNDeletePlatformCredential((uint)id.Length, id);
            int left = List().Length;
            Console.WriteLine("trialPasskey={0} result=0x{1:X8} count={2}", hr == 0 && left == 0 ? "deleted" : "failed", hr, left);
            return hr == 0 && left == 0 ? 0 : 1;
        }
        catch (Exception e)
        {
            Console.WriteLine("trialPasskey=failed:{0}", e is InvalidOperationException ? e.Message : e.GetType().Name);
            return 1;
        }
    }

    public static int Main(string[] args)
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("trialPasskey=unsupported");
            return 2;
        }
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.WriteLine("trialPasskey=refused:elevated");
                return 1;
            }
        }
        return Run(args);
    }
}
