using System.Diagnostics;
using System.Globalization;

internal static class Timestamp
{
    internal static string? SessionEndpoint { get; set; }
    private static string? sessionTrust;

    internal static string? ConfiguredEndpoint => SessionEndpoint ?? Environment.GetEnvironmentVariable("LYRA_TSA_URL")
        ?? TsaDiscovery.SavedEndpoint();

    public static string Authority => ConfiguredEndpoint ?? throw new ArgumentException(Messages.AuthorityConfig);

    private static string Trust => sessionTrust ?? Environment.GetEnvironmentVariable("LYRA_TSA_CA")
        ?? SystemTrust();

    private static string SystemTrust()
    {
        foreach (string path in new[] { "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem" })
        {
            if (File.Exists(path)) return path;
        }
        throw new ArgumentException(Messages.TrustConfig);
    }

    public static void CheckConfiguration()
    {
        if (!IsEndpoint(Authority)) throw new ArgumentException(Messages.HttpEndpointRequired);
        CheckTrust();
    }

    internal static bool IsEndpoint(string? endpoint) =>
        Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https"
        && uri.Host.Length > 0 && uri.UserInfo.Length == 0;

    internal static void SaveTrust(string directory)
    {
        CopyTrust(directory);
        sessionTrust = Path.GetFullPath(Path.Combine(directory, Evidence.TsaTrust));
    }

    internal static void CopyTrust(string directory)
    {
        using (var source = File.OpenRead(Trust))
        using (var saved = Session.NewFile(directory, Evidence.TsaTrust))
        {
            source.CopyTo(saved);
            saved.Flush(true);
        }
    }

    internal static void CheckTrust()
    {
        if (!File.Exists(Trust)) throw new FileNotFoundException(Messages.MissingCA, Trust);
    }

    internal static void Run(bool signing, string program, params string[] args)
        => RunAsync(signing, program, args).GetAwaiter().GetResult();

    private static async Task<string> RunAsync(bool signing, string program, params string[] args)
    {
        var start = signing ? RecordingShutdown.FinalizationHelper(program) : new ProcessStartInfo(program);
        start.RedirectStandardOutput = true;
        start.RedirectStandardError = true;
        foreach (string arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new IOException(Messages.StartFailed(program));
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        await Task.WhenAll(stdout, stderr);
        if (process.ExitCode != 0) throw new IOException(Messages.ProgramFailed(program, stderr.Result.Trim()));
        return stdout.Result;
    }

    public static void Sign(string path)
    {
        string query = path + ".tsq";
        string response = path + ".pending";
        Run(true, "openssl", "ts", "-query", "-data", path, "-sha256", "-cert", "-out", query);
        Request(query, response, Authority, "30").GetAwaiter().GetResult();
        File.Move(response, path + Evidence.ReceiptExtension);
        File.Delete(query);
    }

    internal static async Task<double> Request(string query, string response, string endpoint, string timeout, bool measure = false)
    {
        string elapsed = await RunAsync(true, "curl", "-q", "--silent", "--show-error", "--fail", "--max-time", timeout,
            "--request", "POST", "--proto", "=http,https", "--header", "Content-Type: application/timestamp-query",
            "--data-binary", "@" + query, "--write-out", measure ? "%{time_total}" : "",
            "--output", response, "--url", endpoint);
        await RunAsync(true, "openssl", "ts", "-verify", "-queryfile", query, "-in", response, "-CAfile", Trust);
        return measure ? double.Parse(elapsed, CultureInfo.InvariantCulture) * 1000 : 0;
    }

    public static void SaveCertificates(string receipt, string destination)
    {
        using var temp = new TemporaryTsaDirectory();
        string token = Path.Combine(temp.Path, "token.der");
        Run(true, "openssl", "ts", "-reply", "-in", receipt, "-token_out", "-out", token);
        Run(true, "openssl", "pkcs7", "-inform", "DER", "-in", token, "-print_certs", "-quiet", "-out", destination);
    }

    public static string ReceiptTime(string path)
    {
        string response = RunAsync(false, "openssl", "ts", "-reply", "-in",
            path + Evidence.ReceiptExtension, "-text").GetAwaiter().GetResult();
        const string prefix = "Time stamp:";
        string? line = response.Split('\n').FirstOrDefault(line => line.StartsWith(prefix, StringComparison.Ordinal));
        return line == null ? throw new InvalidDataException(Messages.BadTimestamp) : line[prefix.Length..].Trim();
    }

    public static void Verify(string path) =>
        Run(false, "openssl", "ts", "-verify", "-data", path, "-in", path + Evidence.ReceiptExtension, "-CAfile", Trust);
}
