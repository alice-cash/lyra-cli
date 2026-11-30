using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal static class Session
{
    private static string LogDirectory() => LyraConfig.Get("log_dir") ?? Path.Combine(LyraConfig.Home, ".local/share/lyra");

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
