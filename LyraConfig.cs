using System.Text;

internal static class LyraConfig
{
    public static string Home
    {
        get
        {
            string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify);
            return Path.IsPathFullyQualified(home) ? home : throw new IOException(Messages.NoHome);
        }
    }

    private static string DefaultDirectory => Path.Combine(Home, ".config", "lyra");
    public static string DirectoryPath => Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { } root &&
        Path.IsPathFullyQualified(root) ? Path.Combine(root, "lyra") : DefaultDirectory;

    public static string FilePath => Environment.GetEnvironmentVariable("LYRA_CONFIG") ?? Path.Combine(DirectoryPath, "config");
    private const string Defaults = """
        # Lyra saves recordings under log_dir/sessions.
        log_dir=~/.local/share/lyra
        # Request a timestamp at this interval when there is new output (1–60 seconds).
        checkpoint_seconds=15

        # Choose an RFC 3161 timestamp authority that you and your reviewers trust.
        # Its signed timestamp lets a reviewer verify that the recorded data
        # existed by the time the authority reports.
        # Example endpoint: http://timestamp.digicert.com
        # tsa_url=https://your-authority.example/timestamp

        # Lyra uses the system CA bundle by default. Set tsa_ca to use your own PEM bundle.
        # tsa_ca=/path/to/trusted-tsa-ca.pem

        # CLI messages follow your locale by default. Set language to override it.
        # language=en

        # Set both paths to save an encrypted copy of the terminal output.
        # archive_dir=/secondary-volume/lyra
        # archive_public_key=/path/to/lyra-recipient.asc
        """ + "\n";

    private static readonly Lazy<Dictionary<string, string>> Values = new(Load);

    private static Dictionary<string, string> Load()
    {
        var values = new Dictionary<string, string>();
        string path = FilePath;
        if (Read(path, values)) return values;
        if (Environment.GetEnvironmentVariable("LYRA_CONFIG") == null && DirectoryPath != DefaultDirectory &&
            Read(Path.Combine(DefaultDirectory, "config"), values)) return values;

        CreateDefaults(path);
        Read(path, values);
        return values;
    }

    private static void CreateDefaults(string path)
    {
        string directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string temporary = Path.Combine(directory, $".lyra-{Guid.NewGuid():N}.tmp");
        using (var stream = Session.NewFile(directory, Path.GetFileName(temporary)))
        {
            try
            {
                stream.Write(Encoding.UTF8.GetBytes(Defaults));
                stream.Flush(true);
                // Publish only a complete file, including when two CLI processes start together.
                try { File.Move(temporary, path); }
                catch (IOException) when (File.Exists(path)) { }
            }
            finally { File.Delete(temporary); }
        }
    }

    private static bool Read(string path, Dictionary<string, string> values)
    {
        string[] lines;
        try { lines = File.ReadAllLines(path, new UTF8Encoding(false, true)); }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length != 2 || parts[1].Length == 0 ||
                parts[0] is not ("log_dir" or "tsa_url" or "tsa_ca" or "archive_dir" or
                                 "archive_public_key" or "checkpoint_seconds" or "language"))
                throw new FormatException(Messages.BadConfig($"{path}:{i + 1}"));
            string value = parts[1];
            if (parts[0] is "log_dir" or "tsa_ca" or "archive_dir" or "archive_public_key")
            {
                if (value.StartsWith("~/", StringComparison.Ordinal)) value = Path.Combine(Home, value[2..]);
                else if (parts[0] != "log_dir") value = Path.GetFullPath(value, Path.GetDirectoryName(Path.GetFullPath(path))!);
            }
            values[parts[0]] = value;
        }
        return true;
    }

    public static string? Get(string key)
    {
        string? configured = Values.Value.GetValueOrDefault(key);
        string? environment = Environment.GetEnvironmentVariable("LYRA_" + key.ToUpperInvariant());
        if (key is "tsa_url" or "language" && string.IsNullOrWhiteSpace(environment)) return configured;
        return environment ?? configured;
    }
}
