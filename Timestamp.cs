using System.Diagnostics;

internal static class Timestamp
{
    public static string Authority => Environment.GetEnvironmentVariable("LYRA_TSA_URL")
        ?? throw new ArgumentException(Messages.AuthorityConfig);

    private static string Trust => Environment.GetEnvironmentVariable("LYRA_TSA_CA")
        ?? throw new ArgumentException(Messages.TrustConfig);

    public static void CheckConfiguration()
    {
        if (!Uri.TryCreate(Authority, UriKind.Absolute, out var uri) || uri.Scheme != "https")
            throw new ArgumentException(Messages.HttpsRequired);
        if (!File.Exists(Trust)) throw new FileNotFoundException(Messages.MissingCA, Trust);
    }

    private static void Run(bool signing, string program, params string[] args)
    {
        var start = signing ? RecordingShutdown.FinalizationHelper(program) : new ProcessStartInfo(program);
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException(Messages.StartFailed(program));
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        Task.WaitAll(stdout, stderr);
        if (process.ExitCode != 0) throw new IOException(Messages.ProgramFailed(program, stderr.Result.Trim()));
    }

    public static void Sign(string path)
    {
        string query = path + ".tsq";
        string response = path + ".pending";
        Run(true, "openssl", "ts", "-query", "-data", path, "-sha256", "-cert", "-out", query);
        Run(true, "curl", "-q", "--silent", "--show-error", "--fail", "--max-time", "30",
            "--header", "Content-Type: application/timestamp-query", "--data-binary", "@" + query,
            "--output", response, "--url", Authority);
        Run(true, "openssl", "ts", "-verify", "-queryfile", query, "-in", response, "-CAfile", Trust);
        File.Move(response, path + Evidence.ReceiptExtension);
        File.Delete(query);
    }

    public static void Verify(string path) =>
        Run(false, "openssl", "ts", "-verify", "-data", path, "-in", path + Evidence.ReceiptExtension, "-CAfile", Trust);
}
