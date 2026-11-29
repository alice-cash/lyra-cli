using System.Diagnostics;
using System.Text.Json;

internal static class Playback
{
    private static string Resource(string name)
    {
        using var stream = typeof(Playback).Assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private sealed record Selection(string[] Ranges, string Reason);

    public static async Task<string?> Review(string directory, string? destination)
    {
        Disclosure.Verify(directory, false);
        using var temp = new TemporaryTsaDirectory();
        string result = Path.Combine(temp.Path, "selection.json");
        var start = new ProcessStartInfo("python3");
        foreach (string arg in new[] { "-I", "-c", Resource("playback.py"),
            Path.Combine(Evidence.PrivateDirectory(directory), Evidence.Output),
            Path.Combine(Evidence.PublicDirectory(directory), Evidence.Timing), result })
            start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException(Messages.StartFailed("python3"));
        child.WaitForExit();
        if (child.ExitCode != 0) throw new IOException(Messages.PlaybackFailed);
        if (!File.Exists(result)) return null;

        var selection = JsonSerializer.Deserialize<Selection>(File.ReadAllBytes(result))
            ?? throw new InvalidDataException(Messages.BadDisclosure);
        directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        destination ??= directory + "-redacted-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fffffff");
        string endpoint = Path.Combine(Evidence.PrivateDirectory(directory), Evidence.TsaEndpoint);
        if (Environment.GetEnvironmentVariable("LYRA_TSA_URL") == null && File.Exists(endpoint))
            Timestamp.SessionEndpoint = File.ReadAllText(endpoint).Trim();
        if (Timestamp.ConfiguredEndpoint == null) Timestamp.SessionEndpoint = await TsaDiscovery.Find(null, save: false);
        Timestamp.CheckConfiguration();
        Disclosure.Export(directory, destination,
            selection.Ranges, selection.Reason);
        return Path.GetFullPath(destination);
    }

    public static void WriteTools(string directory)
    {
        Session.Write(directory, Evidence.Verifier, Resource(Evidence.Verifier));
        Session.Write(directory, Evidence.Readme, Resource(Messages.BundleReadmeResource));
    }

    public static (long Offset, int Bit)? LocateBitFlip(string directory, long start, long end, string root, bool interval, long? witnessStart)
    {
        var command = new ProcessStartInfo("python3") { RedirectStandardOutput = true };
        string source = "__name__ = 'lyra_diagnostic'\n" + Resource(Evidence.Verifier) + """

            directory, start, end, root, interval, witness_start = sys.argv[1:]
            with (Path(directory) / "output.bin").open("rb") as data, (Path(directory) / "witness.bin").open("rb") as witness:
                result = locate_bit_flip(data, witness, int(start), int(end), root, interval == "True",
                                         int(witness_start) if witness_start else None)
                if result:
                    print(*result)
            """;
        foreach (string arg in new[] { "-I", "-c", source, directory,
            FormattableString.Invariant($"{start}"), FormattableString.Invariant($"{end}"), root, interval.ToString(), witnessStart?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "" })
            command.ArgumentList.Add(arg);
        using var child = Process.Start(command);
        if (child == null) return null;
        string[] fields = child.StandardOutput.ReadToEnd().Trim().Split(' ');
        child.WaitForExit();
        return child.ExitCode == 0 && fields.Length == 2 && long.TryParse(fields[0], out long offset) &&
            int.TryParse(fields[1], out int bit) ? (offset, bit) : null;
    }

    public static void Cast(string directory, bool create)
    {
        // Execute the embedded, trusted implementation, never code from the supplied bundle.
        string source = "__name__ = 'lyra_playback'\n" + Resource(Evidence.Verifier);
        var start = new ProcessStartInfo("python3") { RedirectStandardError = true };
        foreach (string arg in new[] { "-I", "-c", source + """

            try:
                cast(Path(sys.argv[1]), sys.argv[2] == 'write')
            except (OSError, ValueError, IndexError, StopIteration) as error:
                sys.exit(str(error))
            """,
            directory, create ? "write" : "verify" }) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException(Messages.StartFailed("python3"));
        string details = child.StandardError.ReadToEnd().Trim();
        child.WaitForExit();
        if (child.ExitCode != 0) throw new InvalidDataException(details.Length == 0 ? Messages.PlaybackFailed : details);
    }
}
