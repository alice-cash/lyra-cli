using System.Diagnostics;
using System.Runtime.InteropServices;

internal static class StatusTerminal
{
    [DllImport("libc", SetLastError = true)]
    private static extern int mkfifo(string path, uint mode);

    // script owns the command PTY. tee copies its output before tmux renders it.
    private const string PaneCommand = """
        { echo "$BASHPID" > "$1/pid"; exec "$2" -q -e -c "$3" /dev/null; } | tee "$1/output"
        codes=("${PIPESTATUS[@]}")
        (( codes[1] == 0 )) && echo "${codes[0]}" > "$1/exit"
        """;

    public static async Task<int> Run(string[] args, (int Width, int Height) size,
        Recorder recorder, RecordingShutdown shutdown, SessionStatus status)
    {
        if (shutdown.Token.IsCancellationRequested) return shutdown.ExitCode;
        string command = Terminal.ScriptCommand(args);
        string tmux = Terminal.FindProgram("tmux")!;
        string script = Terminal.FindProgram("script")!;
        string dir = Directory.CreateTempSubdirectory("lyra-").FullName;
        string socket = Path.Combine(dir, "tmux");
        string fifo = Path.Combine(dir, "output");
        string config = Path.Combine(dir, "tmux.conf");
        string pidFile = Path.Combine(dir, "pid");
        string exitFile = Path.Combine(dir, "exit");
        ProcessStartInfo Tmux(params string[] args)
        {
            var start = RecordingShutdown.FinalizationHelper(tmux);
            start.Environment.Remove("TMUX");
            foreach (string arg in new[] { "-S", socket, "-f", config }.Concat(args))
                start.ArgumentList.Add(arg);
            return start;
        }

        try
        {
            if (mkfifo(fifo, 0x180) != 0) throw new IOException(Messages.StartFailed(fifo));
            // Hold a writer until the attached client exits, including on startup failure.
            using var keepOpen = File.OpenHandle(fifo, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            using var input = new FileStream(fifo, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            string label = status.Text;
            File.WriteAllLines(config, [
                "set -g prefix C-b", "unbind-key -a -T root", "unbind-key -a -T prefix",
                "bind-key -T prefix '[' copy-mode", "bind-key -T prefix C-b send-prefix",
                "set -g mouse on",
                "bind-key -n WheelUpPane if-shell -F '#{||:#{pane_in_mode},#{mouse_any_flag}}' " +
                    "'send-keys -M' 'copy-mode ; send-keys -X -N 3 scroll-up'",
                "bind-key -n WheelDownPane if-shell -F '#{||:#{pane_in_mode},#{mouse_any_flag}}' 'send-keys -M'",
                "bind-key -T copy-mode WheelDownPane send-keys -X -N 3 scroll-down-and-cancel",
                "bind-key -T copy-mode-vi WheelDownPane send-keys -X -N 3 scroll-down-and-cancel",
                "bind-key -n S-PageUp copy-mode -u", "set -g destroy-unattached on",
                "set -g default-shell /bin/sh", "set -g status-position bottom",
                "set -g status-style reverse", "set -g status-format[0] '" + label + "'"
            ]);

            var start = Tmux("new-session", "/bin/bash", "-c", PaneCommand, "lyra", dir, script, command);
            using var client = Process.Start(start)!;
            Task capture = Task.Run(() =>
            {
                byte[] bytes = new byte[4096];
                int count;
                while ((count = input.Read(bytes)) > 0) recorder.Output(bytes.AsSpan(0, count));
            });
            try
            {
                var exited = client.WaitForExitAsync();
                bool stopping = false;
                while (await Task.WhenAny(exited, Task.Delay(150)) != exited)
                {
                    if (capture.IsFaulted) await capture;
                    if (!stopping && shutdown.Token.IsCancellationRequested && File.Exists(pidFile) &&
                        int.TryParse(File.ReadAllText(pidFile), out int pid))
                        stopping = Terminal.Signal(pid, 15) == 0;
                    if (Terminal.Size() is { } current && current != size)
                    {
                        size = current;
                        Terminal.Signal(client.Id, 28); // Refresh the detached client from the physical terminal size.
                        recorder.Resize(size.Width, Math.Max(1, size.Height - 1));
                    }
                    string currentLabel = status.Text;
                    if (label != currentLabel)
                    {
                        using var update = Process.Start(Tmux("set-option", "-g", "status-format[0]", currentLabel))!;
                        await update.WaitForExitAsync();
                        label = currentLabel;
                    }
                }
            }
            finally
            {
                if (!client.HasExited) client.Kill();
                await client.WaitForExitAsync();
                keepOpen.Dispose();
                await capture;
            }
            if (!File.Exists(exitFile)) throw new IOException(Messages.StatusSessionInterrupted);
            return shutdown.ExitCode != 0 ? shutdown.ExitCode : int.Parse(File.ReadAllText(exitFile));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
