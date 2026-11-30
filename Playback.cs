using System.Diagnostics;

internal sealed record PlaybackSelection(string? Reason);

internal static class Playback
{
    private static string Resource(string name)
    {
        using var stream = typeof(Playback).Assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static string EmbeddedVerifier()
    {
        // Skip the standalone CLI entry point while keeping the module discoverable by dataclasses.
        return "import sys\nsys.modules['lyra_verifier'] = sys.modules[__name__]\n__name__ = 'lyra_verifier'\n"
            + Resource(Evidence.Verifier);
    }

    public static string? Review(string directory, string? destination)
    {
        directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        Disclosure.Verify(directory, false);
        var timeline = PlaybackTimeline.Load(
            Path.Combine(Evidence.PrivateDirectory(directory), Evidence.Output),
            Path.Combine(Evidence.PublicDirectory(directory), Evidence.Timing));
        string sessionId = File.ReadAllLines(Path.Combine(Evidence.PublicDirectory(directory), Evidence.Index))[1];
        string statePath = PlaybackStateStore.PathForSession(directory, sessionId);
        PlaybackRedactions redactions = PlaybackStateStore.Load(statePath, timeline, sessionId);
        PlaybackSelection? selection = PlaybackViewer.Run(timeline, redactions);
        if (selection == null) return null;
        PlaybackStateStore.Save(statePath, timeline, redactions.Ranges, sessionId);
        if (string.IsNullOrWhiteSpace(selection.Reason)) return null;
        destination ??= directory + "-redacted-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fffffff");
        Disclosure.Export(directory, destination,
            PlaybackStateStore.ToExportSpecs(timeline, redactions.Ranges, selection.Reason), selection.Reason);
        redactions.AssignReasonToUnassigned(selection.Reason);
        PlaybackStateStore.Save(statePath, timeline, redactions.Ranges, sessionId);
        return Path.GetFullPath(destination);
    }

    public static void WriteTools(string directory)
    {
        Session.Write(directory, Evidence.Verifier, Resource(Evidence.Verifier));
        Session.Write(directory, Evidence.Readme, Resource(Messages.BundleReadmeResource));
    }

    public static (long Offset, int Bit)? LocateBitFlip(string directory, long start, long end, string root, long witnessStart)
    {
        var command = new ProcessStartInfo("python3") { RedirectStandardOutput = true };
        string source = EmbeddedVerifier() + """

            directory, start, end, root, witness_start = sys.argv[1:]
            with (Path(directory) / "output.bin").open("rb") as data, (Path(directory) / "witness.bin").open("rb") as witness:
                result = locate_bit_flip(data, witness, int(start), int(end), root, int(witness_start))
                if result:
                    print(*result)
            """;
        foreach (string arg in new[] { "-I", "-c", source, directory,
            FormattableString.Invariant($"{start}"), FormattableString.Invariant($"{end}"), root, witnessStart.ToString(System.Globalization.CultureInfo.InvariantCulture) })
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
        string source = EmbeddedVerifier();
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
