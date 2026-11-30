using System.Diagnostics;
using System.Runtime.InteropServices;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("linux")]

internal static class Terminal
{
    [StructLayout(LayoutKind.Sequential)]
    private struct WindowSize
    {
        public ushort Rows, Columns, PixelWidth, PixelHeight;
    }

    [DllImport("libc", EntryPoint = "ioctl")]
    private static extern int GetWindowSize(int fd, nuint request, out WindowSize size);

    [DllImport("libc", EntryPoint = "kill")]
    internal static extern int Signal(int pid, int signal);

    public static (int Width, int Height)? Size()
    {
        foreach (int fd in new[] { 0, 1, 2 })
            if (GetWindowSize(fd, 0x5413, out var size) == 0 && size.Columns > 0 && size.Rows > 0)
                return (size.Columns, size.Rows);
        return null;
    }

    [DllImport("libc", EntryPoint = "faccessat", CharSet = CharSet.Ansi)]
    private static extern int FileAccessAt(int directoryFd, string path, int mode, int flags);

    public static string? FindProgram(string name)
    {
        foreach (string directory in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':'))
        {
            string path = name.Contains('/') ? name : Path.Combine(directory, name);
            const int atFdcwd = -100, execute = 1, atEaccess = 0x200;
            if (File.Exists(path) && FileAccessAt(atFdcwd, path, execute, atEaccess) == 0)
                return Path.GetFullPath(path);
        }
        return null;
    }

    // script's command argument is interpreted by a shell. Quote every argv element.
    private static string ShellQuote(string value) => "'" + value.Replace("'", "'\\''") + "'";

    internal static string ScriptCommand(string[] args, string setup = "")
    {
        string executable = FindProgram(args[0]) ?? throw new IOException(Messages.CannotExecute(args[0]));
        var command = string.Join(" ", args.Skip(1).Prepend(executable).Select(ShellQuote));
        string? shell = Environment.GetEnvironmentVariable("SHELL");
        string restoreShell = shell == null ? "unset SHELL" : "export SHELL=" + ShellQuote(shell);
        return $"{restoreShell}; {setup}exec {command}";
    }

    public static bool CanShowStatus((int Width, int Height) size) =>
        size.Height > 1 && !Console.IsInputRedirected && !Console.IsOutputRedirected &&
        Environment.GetEnvironmentVariable("TERM") is { Length: > 0 } term && term != "dumb" &&
        FindProgram("tmux") != null && FindProgram("/bin/bash") != null && FindProgram("tee") != null;

    public static async Task<int> Run(string[] args, (int Width, int Height) size, Recorder recorder, RecordingShutdown shutdown)
    {
        var command = ScriptCommand(args, $"/usr/bin/stty cols {size.Width} rows {size.Height}; ");
        string script = FindProgram("script") ?? throw new IOException(Messages.ScriptRequired);
        var start = new ProcessStartInfo(script) { RedirectStandardOutput = true, UseShellExecute = false };
        start.Environment["SHELL"] = "/bin/sh";
        foreach (var arg in new[] { "-q", "-e", "-c", command, "/dev/null" })
            start.ArgumentList.Add(arg);

        using var child = new Process { StartInfo = start };
        if (shutdown.Token.IsCancellationRequested) return shutdown.ExitCode;
        child.Start();
        int pid = child.Id;
        // Registration also runs immediately if a signal arrived during Start.
        using var stopping = shutdown.Token.Register(() =>
        {
            if (!child.HasExited) Signal(pid, 15);
        });

        using var stop = new CancellationTokenSource();
        Task resizing = WatchSize(child.Id, size, recorder, stop.Token);
        try
        {
            var screen = Console.OpenStandardOutput();
            var output = child.StandardOutput.BaseStream;
            byte[] buffer = new byte[4096];
            int count;
            while ((count = await output.ReadAsync(buffer)) != 0)
            {
                recorder.Output(buffer.AsSpan(0, count));
                try { await screen.WriteAsync(buffer.AsMemory(0, count)); }
                catch (IOException) { }
            }
            await child.WaitForExitAsync();
            return shutdown.ExitCode == 0 ? child.ExitCode : shutdown.ExitCode;
        }
        catch
        {
            if (!child.HasExited) child.Kill(entireProcessTree: true);
            await child.WaitForExitAsync();
            throw;
        }
        finally
        {
            stop.Cancel();
            await resizing;
        }
    }

    private static async Task WatchSize(int pid, (int Width, int Height) last, Recorder recorder, CancellationToken stop)
    {
        try
        {
            while (true)
            {
                await Task.Delay(250, stop);
                if (Size() is { } current && current != last)
                {
                    last = current;
                    Signal(pid, 28); // SIGWINCH tells script to refresh its slave PTY.
                    recorder.Resize(current.Width, current.Height);
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }
}
