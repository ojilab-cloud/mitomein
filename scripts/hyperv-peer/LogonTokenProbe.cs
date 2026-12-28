using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

// Inspect only the caller's token. Unlike WindowsIdentity.Groups, TokenLogonSid
// specifically requests the logon group. Never return SID, LUID or buffer data.
public static class LogonTokenProbe
{
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int capacity, out int written);

    private static string Inspect(IntPtr token, int kind)
    {
        int length;
        if (GetTokenInformation(token, kind, IntPtr.Zero, 0, out length)) return "unexpected-size";
        int error = Marshal.GetLastWin32Error();
        if (error != 122) return "size-error-" + error;
        if (length < 16 || length > 65536) return "size-out-of-range";
        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            int written;
            if (!GetTokenInformation(token, kind, buffer, length, out written))
                return "read-error-" + Marshal.GetLastWin32Error();
            if (written < 16 || written > length) return "invalid-length";
            // TOKEN_STATISTICS starts with TokenId then AuthenticationId (two LUIDs).
            if (kind == 10) return Marshal.ReadInt64(buffer, 8) != 0 ? "present" : "zero";
            // x64 TOKEN_GROUPS: count, padding, SID_AND_ATTRIBUTES (pointer, flags).
            if (written < 24 || Marshal.ReadInt32(buffer) != 1) return "not-single";
            const uint logonId = 0xc0000000;
            if ((unchecked((uint)Marshal.ReadInt32(buffer, 16)) & logonId) != logonId) return "missing-flags";
            long offset = Marshal.ReadIntPtr(buffer, 8).ToInt64() - buffer.ToInt64();
            if (offset < 24 || offset > written - 20) return "invalid-sid-range";
            // S-1-5-5-X-Y: inspect only the public prefix, not the two logon-specific subauthorities.
            byte[] prefix = { 1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0 };
            for (int i = 0; i < prefix.Length; i++)
                if (Marshal.ReadByte(buffer, (int)offset + i) != prefix[i]) return "other-prefix";
            return "one";
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    public static string Check()
    {
        if (IntPtr.Size != 8 || Environment.OSVersion.Platform != PlatformID.Win32NT) return "unsupported";
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                return "standard-user-required";
            string sid = Inspect(identity.Token, 28);
            string authentication = Inspect(identity.Token, 10);
            GC.KeepAlive(identity);
            return "tokenLogonSid=" + sid + " authenticationId=" + authentication;
        }
    }
}
