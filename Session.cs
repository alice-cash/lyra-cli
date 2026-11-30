using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal static class Session
{
    private static string LogDirectory()
    {
        string home = Environment.GetEnvironmentVariable("HOME") ?? throw new IOException(Messages.NoHome);
        string config = Environment.GetEnvironmentVariable("LYRA_CONFIG") ?? Path.Combine(home, ".config/lyra/config");
        string log = Path.Combine(home, ".local/share/lyra");
        string[] lines;
        try { lines = File.ReadAllLines(config, new UTF8Encoding(false, true)); }
        catch (FileNotFoundException) { return log; }
        catch (DirectoryNotFoundException) { return log; }

        foreach (var raw in lines)
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var parts = line.Split('=', 2, StringSplitOptions.TrimEntries);
            if (parts.Length != 2 || parts[0] != "log_dir" || parts[1].Length == 0)
                throw new FormatException(Messages.BadConfig(line));
            log = parts[1].StartsWith("~/", StringComparison.Ordinal) ? Path.Combine(home, parts[1][2..]) : parts[1];
        }
        return log;
    }

    private static string StoredSession(string id) => Path.Combine(LogDirectory(), "sessions", id);

    public static string ResolveDirectory(string session)
    {
        if (session.Length == 0 || session != Path.GetFileName(session) || Directory.Exists(session))
            return session;
        return StoredSession(session);
    }

    public static string Create()
    {
        var now = DateTimeOffset.UtcNow;
        string id = $"{now.ToUnixTimeSeconds()}-{now.Ticks % TimeSpan.TicksPerSecond * 100:D9}-{Environment.ProcessId}";
        string directory = StoredSession(id);
        CreatePrivateDirectory(Path.GetFullPath(Path.Combine(directory, Evidence.Private)));
        CreatePrivateDirectory(Path.GetFullPath(Path.Combine(directory, Evidence.Public, Evidence.Blocks)));
        return directory;
    }

    private static void CreatePrivateDirectory(string directory)
    {
        if (Directory.Exists(directory)) return;
        if (Path.GetDirectoryName(directory) is { } parent)
            CreatePrivateDirectory(parent);
        Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public static string Quote(string value) => JsonSerializer.Serialize(value, new JsonSerializerOptions
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    });

    public static FileStream NewFile(string directory, string name) =>
        new(Path.Combine(directory, name), new FileStreamOptions
        {
            Mode = FileMode.CreateNew, Access = FileAccess.Write,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        });

    public static void Write(string directory, string name, string contents)
    {
        using var file = NewFile(directory, name);
        file.Write(Encoding.UTF8.GetBytes(contents));
        file.Flush(true);
    }

    public static readonly string[] ArchiveFiles = [Evidence.Command, Evidence.Exit, Evidence.Output, Evidence.Salts, Evidence.Cast];

    public static void Seal(string directory)
    {
        var manifest = new StringBuilder();
        foreach (var name in ArchiveFiles)
        {
            using var input = File.OpenRead(Path.Combine(directory, name));
            string digest = Convert.ToHexString(SHA512.HashData(input)).ToLowerInvariant();
            manifest.Append($"{digest}  {name}\n");
        }
        Write(directory, Evidence.PrivateManifest, manifest.ToString());
    }
}
