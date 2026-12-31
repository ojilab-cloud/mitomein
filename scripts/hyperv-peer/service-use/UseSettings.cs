using System;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

/// <summary>The one registration this service answers for, entered by the administrator. The file
/// lies beside the executable: whoever can change it could also replace the executable, so its
/// protection is that of the folder. It holds no secret.</summary>
internal sealed class UseSettings
{
    internal const string FileName = "use-settings.txt";
    private const int MaximumBytes = 2048;

    // Seven lines in this order, each ended by LF. No comments, names, defaults or spare lines.
    private static readonly Regex Lines = new Regex(@"\A(?:(?<line>[!-~]{1,256})\n){7}\z", RegexOptions.CultureInvariant);

    public readonly GuestRuntimeRegistration Registration;
    public readonly SecurityIdentifier Human;
    public readonly string KeyFingerprint; // Lowercase hex SHA-256 of the registered public point.

    private UseSettings(GuestRuntimeRegistration registration, SecurityIdentifier human, string keyFingerprint)
    {
        Registration = registration;
        Human = human;
        KeyFingerprint = keyFingerprint;
    }

    /// <summary>Throws unless the whole file is valid.</summary>
    public static UseSettings Load()
    {
        using (FileStream file = new FileStream(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, FileName),
            FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            byte[] bytes = new byte[MaximumBytes + 1];
            int length = 0, count;
            while (length < bytes.Length && (count = file.Read(bytes, length, bytes.Length - length)) > 0) length += count;
            if (length > MaximumBytes) throw new InvalidDataException();
            return Parse(Encoding.GetEncoding(28591).GetString(bytes, 0, length)); // One char per byte.
        }
    }

    internal static UseSettings Parse(string text)
    {
        Match match = Lines.Match(text);
        if (!match.Success) throw new InvalidDataException();
        CaptureCollection line = match.Groups["line"].Captures;
        if (!Regex.IsMatch(line[6].Value, @"\A[0-9a-f]{64}\z")) throw new InvalidDataException();
        return new UseSettings(
            new GuestRuntimeRegistration(line[0].Value, line[1].Value, Guid.ParseExact(line[2].Value, "D"), line[3].Value, line[4].Value),
            new SecurityIdentifier(line[5].Value), line[6].Value);
    }
}
