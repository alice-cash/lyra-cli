using System.Diagnostics;

internal static class Playback
{
    private static string Resource(string name)
    {
        using var stream = typeof(Playback).Assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    public static void WriteTools(string directory)
    {
        Session.Write(directory, Evidence.Verifier, Resource(Evidence.Verifier));
        Session.Write(directory, Evidence.Readme, Resource(Messages.BundleReadmeResource));
    }

    public static void Cast(string directory, bool create)
    {
        // Execute the embedded, trusted implementation, never code from the supplied bundle.
        string source = "__name__ = 'lyra_playback'\n" + Resource(Evidence.Verifier);
        var start = new ProcessStartInfo("python3");
        foreach (string arg in new[] { "-I", "-c", source + "\ncast(Path(sys.argv[1]), sys.argv[2] == 'write')",
            directory, create ? "write" : "verify" }) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException(Messages.StartFailed("python3"));
        child.WaitForExit();
        if (child.ExitCode != 0) throw new InvalidDataException(Messages.PlaybackFailed);
    }
}
