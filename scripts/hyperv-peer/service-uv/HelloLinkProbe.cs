using System;
using System.Diagnostics;
using System.IO;

// Attended desktop trial: one Windows verification of the person running this process, then
// reuse of the held standard UV without asking again. The host and the registration are
// invented. Grants nothing, stores nothing and prints fixed words only. It relies on
// OwnLogon, which describes this process alone, so it is not a design for the service.
internal static class HelloLinkProbe
{
    private const string Host = "synthetic-trial-host";
    private const int Seconds = 600; // Includes the time before the button is pressed.

    internal enum Question { NotAsked, Verified, NoResult, RequestFailed, NotCompleted, Declined, Unavailable, AskedAgain }

    internal delegate LogonRefusal ReadLogon(out WindowsLogon logon);

    private sealed class OwnProcess : ICurrentLogon
    {
        private readonly ReadLogon read;
        public LogonRefusal Last;
        public OwnProcess(ReadLogon read) { this.read = read; }

        public LogonObservation Read()
        {
            WindowsLogon logon;
            Last = read(out logon);
            return Last == LogonRefusal.None ? new LogonObservation(Host, logon) : null;
        }
    }

    // Asks at most once in the life of the trial, whatever the answer was.
    private sealed class OneQuestion : IUserVerifier
    {
        private readonly Func<string[], int> probe;
        private bool asked;
        public Question Answer;
        public OneQuestion(Func<string[], int> probe) { this.probe = probe; }

        public VerificationOutcome Verify(LogonObservation logon)
        {
            if (asked) { Answer = Question.AskedAgain; return VerificationOutcome.Unknown; }
            asked = true;
            Answer = Question.Unavailable;
            Answer = Ask();
            return Answer == Question.Verified ? VerificationOutcome.Verified : VerificationOutcome.NotVerified;
        }

        // The observed #145 trial, unchanged: its window needs an explicit press and its button
        // works once. It prints raw status values, which are dropped here.
        private Question Ask()
        {
            TextWriter output = Console.Out;
            int exit;
            Console.SetOut(TextWriter.Null);
            try { exit = probe(new[] { "--local-verification-once" }); }
            finally { Console.SetOut(output); }
            switch (exit)
            {
                case 0: return Question.Verified;
                case 10: return Question.NoResult; // Closed before or during the request.
                case 11: return Question.RequestFailed;
                case 12: return Question.NotCompleted;
                case 13: return Question.Declined;
                default: return Question.Unavailable;
            }
        }
    }

    internal static bool Run(ReadLogon read, Func<string[], int> probe, Func<long> unixSeconds, Func<TimeSpan> monotonic, out string report)
    {
        OwnProcess logons = new OwnProcess(read);
        OneQuestion question = new OneQuestion(probe);
        string confirmed = "skipped", reused = "skipped", closed = "skipped";
        bool ok = false;
        LogonObservation first = logons.Read();
        if (first != null)
        {
            // Trial mapping: whoever runs this process is the registered person.
            SessionUserVerification uv = new SessionUserVerification(Host, first.Logon.Human, Seconds, logons, question, unixSeconds, monotonic);
            StandardUserVerification one = null, two = null, none;
            try
            {
                UvRefusal refusal = uv.Confirm();
                confirmed = refusal.ToString();
                if (refusal == UvRefusal.None)
                {
                    refusal = uv.TryGetCurrent(out one);
                    if (refusal == UvRefusal.None) refusal = uv.TryGetCurrent(out two);
                    reused = refusal.ToString();
                }
            }
            finally { uv.Close(); }
            UvRefusal after = uv.TryGetCurrent(out none);
            closed = after.ToString();
            ok = one != null && two != null && one.ExpiresAt == two.ExpiresAt && question.Answer == Question.Verified
                && after == UvRefusal.Closed && none == null;
        }
        report = "helloLink=" + (ok ? "ok" : "refused") + " logon=" + logons.Last + " question=" + question.Answer
            + " confirm=" + confirmed + " reuse=" + reused + " end=" + closed;
        return ok;
    }

    [STAThread] // Required by the window of the #145 trial.
    public static int Main(string[] args)
    {
        if (args.Length != 1 || args[0] != "--hello-link-once" || Environment.OSVersion.Platform != PlatformID.Win32NT)
        {
            Console.WriteLine("helloLink=unsupported");
            return 2;
        }
        try
        {
            Stopwatch elapsed = Stopwatch.StartNew();
            string report;
            bool ok = Run(OwnLogon.TryRead, ConsentInteropProbe.Main,
                delegate { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds; },
                delegate { return elapsed.Elapsed; }, out report);
            Console.WriteLine(report);
            return ok ? 0 : 1;
        }
        catch (Exception)
        {
            Console.WriteLine("helloLink=unexpected");
            return 1;
        }
    }
}
