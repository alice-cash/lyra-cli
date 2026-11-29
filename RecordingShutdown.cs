using System.Diagnostics;
using System.Runtime.InteropServices;

internal sealed class RecordingShutdown : IDisposable
{
    private readonly CancellationTokenSource stop = new();
    private readonly List<PosixSignalRegistration> handlers = [];
    private int exitCode;

    public RecordingShutdown()
    {
        try
        {
            Register(PosixSignal.SIGHUP, 129);
            Register(PosixSignal.SIGINT, 130);
            Register(PosixSignal.SIGQUIT, 131);
            Register(PosixSignal.SIGTERM, 143);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    private void Register(PosixSignal signal, int code)
    {
        handlers.Add(PosixSignalRegistration.Create(signal, context =>
        {
            context.Cancel = true;
            if (Interlocked.CompareExchange(ref exitCode, code, 0) == 0) stop.Cancel();
        }));
    }

    public CancellationToken Token => stop.Token;
    public int ExitCode => Volatile.Read(ref exitCode);

    // Noninteractive helpers must finish even when the terminal signals its whole foreground group.
    public static ProcessStartInfo FinalizationHelper(string program)
    {
        var start = new ProcessStartInfo("setsid");
        start.ArgumentList.Add("--wait");
        start.ArgumentList.Add("--");
        start.ArgumentList.Add(program);
        return start;
    }

    public void Dispose()
    {
        foreach (var handler in handlers) handler.Dispose();
        stop.Dispose();
    }
}
