using System;
using System.Threading;

// Runs work in a real ServiceLifecycle whose SCM reports and provider check always succeed.
// Shared by the signer checks and the Broker check, which can obtain a window in no other way.
internal static class SyntheticLifecycle
{
    /// <summary>Returns the reported states once the lifecycle has ended or abandoned the process.</summary>
    /// <param name="work">Receives the window and the action that requests a stop.</param>
    public static string Run(int stopMilliseconds, int signingMilliseconds, Action<ServiceLifecycle.SigningWindow, Action> work)
    {
        string events = "";
        ServiceLifecycle lifecycle = null;
        lifecycle = new ServiceLifecycle(
            delegate(ServiceState state, uint code) { events += state + " "; return true; },
            delegate { return StopCode.None; }, delegate { return StopCode.None; },
            delegate(CancellationToken stop, ServiceLifecycle.SigningWindow window)
            {
                work(window, lifecycle.RequestStop);
                return StopCode.None;
            },
            delegate { events += "abandoned"; }, TimeSpan.FromSeconds(5),
            TimeSpan.FromMilliseconds(stopMilliseconds), TimeSpan.FromMilliseconds(signingMilliseconds));
        lifecycle.Run();
        return events.Trim();
    }

    /// <summary>One operation in its own lifecycle, with its result or exception.</summary>
    public static T Within<T>(Func<ServiceLifecycle.SigningWindow, T> operation)
    {
        T result = default(T);
        Exception error = null;
        Run(20000, 20000, delegate(ServiceLifecycle.SigningWindow window, Action stop)
        {
            try { result = operation(window); }
            catch (Exception caught) { error = caught; }
        });
        if (error != null) throw error;
        return result;
    }
}
