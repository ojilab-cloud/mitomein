using System;
using System.Collections.Generic;
using System.Reflection;
using System.Security.Principal;

// Offline checks with invented logons, clocks and answers. Never evidence about Windows.
internal static class UvChecks
{
    private const uint Logon = 5, Logoff = 6, Lock = 7, Unlock = 8, Disconnect = 2;
    private const int Day = 86400;
    private static readonly SecurityIdentifier Human = new SecurityIdentifier("S-1-5-21-1-2-3-1001");
    private static int failures;

    private sealed class World : ICurrentLogon, IUserVerifier
    {
        public string Host = "host-1";
        public SecurityIdentifier Person = Human;
        public int Session = 2, State = 0, Flags = 1;
        public long Sid = 11, Luid = 22, Time = 33, Now = 1000;
        public TimeSpan Elapsed = TimeSpan.FromSeconds(50);
        public bool Missing, Throws, ClockThrows;
        public VerificationOutcome Answer = VerificationOutcome.Verified;
        public int Asked;
        public Action DuringVerify = delegate { }, DuringRead = delegate { };
        public readonly SessionUserVerification Uv;

        public World(int seconds = Day)
        {
            Uv = new SessionUserVerification("host-1", Human, seconds, this, this, ReadClock, delegate { return Elapsed; });
        }

        private long ReadClock()
        {
            if (ClockThrows) throw new InvalidOperationException();
            return Now;
        }

        public LogonObservation Read()
        {
            if (Throws) throw new InvalidOperationException();
            LogonObservation read = Missing ? null : new LogonObservation(Host,
                new WindowsLogon(Person, Session, Sid, Luid, Time, State, Flags));
            DuringRead();
            return read;
        }

        public VerificationOutcome Verify(LogonObservation logon)
        {
            Asked++;
            DuringVerify();
            return Answer;
        }

        public void Pass(int seconds)
        {
            Now += seconds;
            Elapsed += TimeSpan.FromSeconds(seconds);
        }

        public string Get()
        {
            StandardUserVerification uv;
            UvRefusal refusal = Uv.TryGetCurrent(out uv);
            if ((uv != null) != (refusal == UvRefusal.None)) return "inconsistent";
            return uv == null ? refusal.ToString() : uv.VerifiedAt + "-" + uv.ExpiresAt;
        }
    }

    private static void Expect(string name, object expected, object actual)
    {
        bool ok = expected.ToString() == actual.ToString();
        if (!ok) failures++;
        Console.WriteLine((ok ? "ok   " : "FAIL ") + name + (ok ? "" : ": expected " + expected + ", got " + actual));
    }

    private static World Confirmed(int seconds = Day)
    {
        World w = new World(seconds);
        if (w.Uv.Confirm() != UvRefusal.None) throw new InvalidOperationException("The healthy case must confirm.");
        return w;
    }

    private static readonly Dictionary<string, Action<World>> Unusable = new Dictionary<string, Action<World>> {
        { "no reading", w => w.Missing = true }, { "failed reading", w => w.Throws = true },
        { "another host", w => w.Host = "host-2" }, { "host in another case", w => w.Host = "HOST-1" },
        { "no host", w => w.Host = null },
        { "another person", w => w.Person = new SecurityIdentifier("S-1-5-21-1-2-3-1002") }, { "no person", w => w.Person = null },
        { "service session", w => w.Session = 0 }, { "no logon SID", w => w.Sid = 0 },
        { "no authentication ID", w => w.Luid = 0 }, { "no logon time", w => w.Time = 0 },
        { "disconnected", w => w.State = 4 }, { "unknown lock state", w => w.Flags = -1 },
    };

    private static readonly Dictionary<string, Action<World>> OtherLogon = new Dictionary<string, Action<World>> {
        { "session", w => w.Session++ }, { "logon SID", w => w.Sid++ }, { "authentication ID", w => w.Luid++ },
        { "logon time", w => w.Time++ },
    };

    private static void CheckConfirm()
    {
        Expect("nothing held at first", "Absent", new World().Get());
        World w = new World();
        w.DuringVerify = delegate { w.Pass(30); };
        Expect("confirm", "None", w.Uv.Confirm());
        Expect("time counts from before the question", "1000-87400", w.Get());

        foreach (KeyValuePair<string, Action<World>> change in Unusable)
        {
            w = new World();
            change.Value(w);
            Expect(change.Key + " before", "Logon 0 Absent", w.Uv.Confirm() + " " + w.Asked + " " + w.Get());
            w = new World();
            Action<World> apply = change.Value;
            w.DuringVerify = delegate { apply(w); };
            Expect(change.Key + " after", "Logon Absent", w.Uv.Confirm() + " " + w.Get());
        }
        foreach (KeyValuePair<string, Action<World>> change in OtherLogon)
        {
            w = new World();
            Action<World> apply = change.Value;
            w.DuringVerify = delegate { apply(w); };
            Expect("another " + change.Key + " after", "LogonChanged Absent", w.Uv.Confirm() + " " + w.Get());
        }
        w = new World { Flags = 0 };
        Expect("locked before", "Logon 0", w.Uv.Confirm() + " " + w.Asked);
        w = new World();
        w.DuringVerify = delegate { w.Flags = 0; };
        Expect("locked after", "Logon Absent", w.Uv.Confirm() + " " + w.Get());

        foreach (VerificationOutcome answer in new[] { VerificationOutcome.Unknown, VerificationOutcome.NotVerified, (VerificationOutcome)9 })
        {
            w = new World { Answer = answer };
            Expect("answer " + answer, "NotVerified Absent", w.Uv.Confirm() + " " + w.Get());
        }
        w = new World();
        w.DuringVerify = delegate { throw new InvalidOperationException(); };
        Expect("failed question", "NotVerified Absent", w.Uv.Confirm() + " " + w.Get());

        w = new World();
        UvRefusal nested = UvRefusal.None;
        w.DuringVerify = delegate { nested = w.Uv.Confirm(); };
        Expect("one question at a time", "None Busy 1", w.Uv.Confirm() + " " + nested + " " + w.Asked);
        w.DuringVerify = delegate { };
        Expect("next question may start", "None", w.Uv.Confirm());
    }

    private static void CheckNotifications()
    {
        foreach (uint type in new[] { Logoff, Logon, Disconnect, 99u })
        {
            World w = Confirmed();
            w.Uv.SessionChanged(type, 2);
            Expect("event " + type, "Absent", w.Get());
            w = new World();
            w.DuringVerify = delegate { w.Uv.SessionChanged(type, 2); };
            Expect("event " + type + " during the question", "Interrupted Absent", w.Uv.Confirm() + " " + w.Get());
        }
        World other = Confirmed();
        other.Uv.SessionChanged(Logoff, 3);
        Expect("another session logs off", "1000-87400", other.Get());
        other.DuringVerify = delegate { other.Uv.SessionChanged(Logoff, 3); };
        Expect("another session logs off during the question", "None", other.Uv.Confirm());

        World early = new World();
        bool sent = false;
        early.DuringRead = delegate { if (!sent) { sent = true; early.Uv.SessionChanged(Logoff, 2); } };
        Expect("logoff during the first reading", "Interrupted Absent", early.Uv.Confirm() + " " + early.Get());
        World late = Confirmed();
        late.DuringRead = delegate { late.Uv.SessionChanged(Logoff, 2); };
        Expect("logoff while reading a held one", "Interrupted Absent", late.Get() + " " + late.Get());

        World locked = Confirmed();
        locked.Uv.SessionChanged(Lock, 2);
        locked.Flags = 0;
        locked.Pass(10);
        Expect("lock keeps it, without extending", "1000-87400", locked.Get());
        locked.Uv.SessionChanged(Unlock, 2);
        locked.Flags = 1;
        Expect("unlock keeps it, without extending", "1000-87400", locked.Get());
    }

    private static void CheckHeld()
    {
        foreach (KeyValuePair<string, Action<World>> change in Unusable)
        {
            World w = Confirmed();
            change.Value(w);
            string first = w.Get();
            w.Missing = w.Throws = false; w.Host = "host-1"; w.Person = Human; w.Session = 2;
            w.Sid = 11; w.Luid = 22; w.Time = 33; w.State = 0; w.Flags = 1;
            Expect(change.Key + " while held, then recovered", "Logon Absent", first + " " + w.Get());
        }
        foreach (KeyValuePair<string, Action<World>> change in OtherLogon)
        {
            World w = Confirmed();
            change.Value(w); // No notification arrives.
            Expect("another " + change.Key + " without notification", "LogonChanged Absent", w.Get() + " " + w.Get());
        }

        World stopped = Confirmed();
        stopped.Uv.Close();
        Expect("stopping", "Closed Closed", stopped.Get() + " " + stopped.Uv.Confirm());
        World stopping = new World();
        stopping.DuringVerify = stopping.Uv.Close;
        Expect("stopping during the question", "Closed", stopping.Uv.Confirm());
        World reading = Confirmed();
        reading.DuringRead = reading.Uv.Close;
        Expect("stopping while reading", "Closed", reading.Get());
        // Same Windows logon, new process: only a new instance exists.
        Expect("restart holds nothing", "Absent", new World().Get());
    }

    private static void CheckTime()
    {
        World w = Confirmed();
        w.Pass(Day - 1);
        Expect("last second", "1000-87400", w.Get());
        w.Pass(1);
        Expect("deadline", "Expired Absent", w.Get() + " " + w.Get());
        w = Confirmed(60);
        w.Pass(60);
        Expect("shorter limit", "Expired", w.Get());
        w = Confirmed();
        w.Now += Day;
        Expect("wall clock alone reaches the deadline", "Expired", w.Get());
        w = Confirmed();
        w.Elapsed += TimeSpan.FromSeconds(Day);
        Expect("wall clock set back", "Expired", w.Get());
        w = Confirmed();
        w.Now--;
        Expect("before the verification", "Clock Absent", w.Get() + " " + w.Get());
        w = Confirmed();
        w.Elapsed -= TimeSpan.FromSeconds(1);
        Expect("monotonic clock went back", "Clock", w.Get());
        w = Confirmed();
        w.ClockThrows = true;
        Expect("unreadable clock", "Clock", w.Get());
        foreach (long now in new[] { -1, long.MaxValue })
        {
            w = new World { Now = now };
            Expect("clock " + now, "Clock 0", w.Uv.Confirm() + " " + w.Asked);
        }
        w = new World(60);
        w.DuringVerify = delegate { w.Pass(60); };
        Expect("answer after the deadline", "Expired Absent", w.Uv.Confirm() + " " + w.Get());

        w = Confirmed();
        w.Pass(100);
        w.Answer = VerificationOutcome.NotVerified;
        Expect("refused renewal changes nothing", "NotVerified 1000-87400", w.Uv.Confirm() + " " + w.Get());
        w.Answer = VerificationOutcome.Verified;
        Expect("a new verification has its own time", "None 1100-87500", w.Uv.Confirm() + " " + w.Get());

        foreach (int seconds in new[] { 0, -1, Day + 1 })
        {
            string result = "accepted";
            try { new World(seconds); } catch (ArgumentOutOfRangeException) { result = "refused"; }
            Expect("limit " + seconds, "refused", result);
        }
    }

    // A new way in, or a new implementation of a port, must change this list on purpose.
    private static void CheckSurface()
    {
        List<string> entries = new List<string>();
        foreach (MethodInfo m in typeof(SessionUserVerification).GetMethods(BindingFlags.Static | BindingFlags.Instance
            | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            if (!m.IsPrivate) entries.Add(m.Name + "(" + string.Join(",", Array.ConvertAll(m.GetParameters(), p => p.ParameterType.Name)) + ")");
        entries.Sort(StringComparer.Ordinal);
        Expect("entry points", "Close() Confirm() SessionChanged(UInt32,Int32) TryGetCurrent(StandardUserVerification&)", string.Join(" ", entries));

        List<string> exposed = new List<string>(), ports = new List<string>();
        foreach (Type t in typeof(SessionUserVerification).Assembly.GetTypes())
        {
            if (t.IsPublic) exposed.Add(t.Name);
            if (t.IsClass && (typeof(ICurrentLogon).IsAssignableFrom(t) || typeof(IUserVerifier).IsAssignableFrom(t))) ports.Add(t.Name);
        }
        Expect("no public types", "", string.Join(" ", exposed));
        Expect("only the checks implement the ports", "World", string.Join(" ", ports));
    }

    public static int Main()
    {
        CheckConfirm();
        CheckNotifications();
        CheckHeld();
        CheckTime();
        CheckSurface();
        Console.WriteLine(failures == 0 ? "synthetic-checks-passed" : failures + " failed");
        return failures == 0 ? 0 : 1;
    }
}
