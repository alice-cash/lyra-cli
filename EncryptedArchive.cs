using System.Diagnostics;

internal sealed class EncryptedArchive : IDisposable
{
    private readonly Process gpg;
    private readonly string pending;
    private readonly Task<string> errors;
    private bool finished;

    private EncryptedArchive(string directory, string key)
    {
        pending = Path.Combine(directory, "output.gpg.partial");
        var start = RecordingShutdown.FinalizationHelper("gpg");
        start.RedirectStandardInput = true;
        start.RedirectStandardError = true;
        foreach (string arg in new[] { "--no-options", "--batch", "--no-tty", "--no-autostart",
            "--compress-algo", "none", "--recipient-file", key, "--output", pending, "--encrypt" })
            start.ArgumentList.Add(arg);
        gpg = Process.Start(start) ?? throw new IOException(Messages.StartFailed("GnuPG"));
        errors = gpg.StandardError.ReadToEndAsync();
    }

    public static EncryptedArchive? Start(string session)
    {
        string? root = Environment.GetEnvironmentVariable("LYRA_ARCHIVE_DIR");
        string? key = Environment.GetEnvironmentVariable("LYRA_ARCHIVE_PUBLIC_KEY");
        if (root == null && key == null) return null;
        if (string.IsNullOrWhiteSpace(root) || string.IsNullOrWhiteSpace(key) || !File.Exists(key))
            throw new ArgumentException(Messages.ArchiveConfig);
        string directory = Path.Combine(Path.GetFullPath(root), Path.GetFileName(session));
        if (Directory.Exists(directory) || directory.StartsWith(Path.GetFullPath(session) + "/", StringComparison.Ordinal))
            throw new IOException(Messages.ArchiveLocation);
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return new EncryptedArchive(directory, Path.GetFullPath(key));
    }

    public void Write(ReadOnlySpan<byte> bytes) => gpg.StandardInput.BaseStream.Write(bytes);

    public string Finish()
    {
        gpg.StandardInput.Close();
        gpg.WaitForExit();
        if (gpg.ExitCode != 0) throw new IOException(Messages.ArchiveFailed(errors.Result.Trim()));
        string path = Path.ChangeExtension(pending, null);
        using (var file = File.Open(pending, FileMode.Open, FileAccess.Write)) file.Flush(true);
        File.Move(pending, path);
        finished = true;
        return path;
    }

    public void Dispose()
    {
        if (!finished && !gpg.HasExited) { gpg.Kill(); gpg.WaitForExit(); }
        gpg.Dispose();
    }
}
