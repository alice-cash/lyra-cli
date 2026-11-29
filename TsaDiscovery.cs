using System.Security.Cryptography;
using System.Text.Json;

internal sealed class TemporaryTsaDirectory : IDisposable
{
    public string Path { get; } = Directory.CreateTempSubdirectory("lyra-tsa-").FullName;
    public void Dispose() => Directory.Delete(Path, recursive: true);
}

internal static class TsaDiscovery
{
    private const string DefaultList = "https://rfc3161.ai.moda/servers.json";
    private static string Settings => Path.Combine(
        Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") ??
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config"),
        "lyra", "tsa-server");

    public static string? SavedEndpoint() => File.Exists(Settings) ? File.ReadAllText(Settings).Trim() : null;

    public static async Task<string> Find(string? list, bool save = true)
    {
        list ??= Environment.GetEnvironmentVariable("LYRA_TSA_SERVERS_URL") ?? DefaultList;
        if (!IsHttps(list)) throw new ArgumentException(Messages.HttpsRequired);
        Timestamp.CheckTrust();
        using var temp = new TemporaryTsaDirectory();
        string data = Path.Combine(temp.Path, "probe");
        string query = data + ".tsq";
        string json = Path.Combine(temp.Path, "servers.json");
        File.WriteAllBytes(data, RandomNumberGenerator.GetBytes(256));
        Timestamp.Run(false, "openssl", "ts", "-query", "-data", data, "-cert", "-sha256", "-out", query);
        Console.Error.WriteLine(Messages.TsaFetching(list));
        Timestamp.Run(false, "curl", "-q", "--fail", "--silent", "--show-error", "--max-time", "15",
            "--proto", "=https", "--output", json, "--url", list);
        using var servers = JsonDocument.Parse(File.ReadAllBytes(json));
        string[] endpoints = servers.RootElement.EnumerateArray()
            .Select(server => server.GetProperty("url").GetString()!)
            .Where(Timestamp.IsEndpoint).Distinct(StringComparer.Ordinal).ToArray();

        Console.Error.WriteLine(Messages.TsaProbing(endpoints.Length));
        var results = await Task.WhenAll(endpoints.Select((endpoint, index) => Probe(endpoint, index)));

        async Task<(string Endpoint, double Milliseconds)> Probe(string endpoint, int index)
        {
            string receipt = Path.Combine(temp.Path, index + ".tsr");
            try
            {
                double milliseconds = await Timestamp.Request(query, receipt, endpoint, "8", measure: true);
                Console.Error.WriteLine(Messages.TsaVerified(endpoint, milliseconds));
                return (endpoint, milliseconds);
            }
            catch (IOException)
            {
                Console.Error.WriteLine(Messages.TsaFailed(endpoint));
                return (endpoint, double.PositiveInfinity);
            }
        }

        var winner = results.OrderBy(result => result.Milliseconds).FirstOrDefault();
        if (winner.Endpoint == null || double.IsPositiveInfinity(winner.Milliseconds))
            throw new IOException(Messages.NoVerifiedTsa);

        if (save) SaveEndpoint(winner.Endpoint);
        Console.WriteLine(Messages.SelectedTsa(winner.Endpoint, winner.Milliseconds));
        return winner.Endpoint;
    }

    private static void SaveEndpoint(string endpoint)
    {
        string settings = Settings;
        Directory.CreateDirectory(Path.GetDirectoryName(settings)!);
        string pending = settings + "." + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(pending, endpoint + "\n");
            File.Move(pending, settings, overwrite: true);
        }
        finally { File.Delete(pending); }
    }

    private static bool IsHttps(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
        && uri.UserInfo.Length == 0;
}
