using System.Diagnostics;
using System.Reflection;

try
{
    Messages.SelectLanguage();

    if (args.Length == 0)
    {
        Console.Error.WriteLine(Messages.Usage);
        return 2;
    }

    if (args[0] is "-h" or "--help")
    {
        if (args.Length > 2 || (args.Length == 2 && args[1] != "all"))
        {
            Console.Error.WriteLine(Messages.Usage);
            return 2;
        }
        Console.WriteLine(Messages.Usage);
        if (args.Length == 2)
        {
            Console.WriteLine();
            Console.WriteLine(Messages.HelpExamples);
        }
        return 0;
    }
    if (args[0] == "--version")
    {
        if (args.Length != 1) throw new ArgumentException(Messages.Usage);
        string version = typeof(Program).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
        Console.WriteLine($"lyra {version.Split('+', 2)[0]}");
        return 0;
    }
    if (args[0] == "--verify")
    {
        if (args.Length != 2) throw new ArgumentException(Messages.ExpectedDirectory);
        var (directoryPath, isExport) = Evidence.VerificationTarget(args[1]);
        var timestamps = new List<string>();
        try
        {
            Disclosure.Verify(directoryPath, isExport,
                (name, time) => timestamps.Add(Messages.VerifiedTimestamp(name, time)));
        }
        finally
        {
            foreach (string timestamp in timestamps) Console.WriteLine(timestamp);
        }
        Console.WriteLine(isExport ? Messages.VerifiedExport : Messages.Verified);
        return 0;
    }
    if (args[0] == "--playback")
    {
        if (args.Length is < 2 or > 3) throw new ArgumentException(Messages.Usage);
        var saved = Playback.Review(Session.ResolveDirectory(args[1]), args.ElementAtOrDefault(2));
        if (saved != null) Console.WriteLine(Messages.SignedExport(saved));
        return 0;
    }
    if (args[0] is "--dump" or "--raw")
    {
        if (args.Length is < 2 or > 3) throw new ArgumentException(Messages.Usage);
        Transcript.Print(Session.ResolveDirectory(args[1]), args.ElementAtOrDefault(2), raw: args[0] == "--raw");
        return 0;
    }
    if (args[0] == "--redact")
    {
        if (args.Length < 4) throw new ArgumentException(Messages.ExpectedExport);
        Disclosure.Export(args[1], args[2], args[3..]);
        Console.WriteLine(Messages.VerifiedExport);
        return 0;
    }
    if (args[0].StartsWith("--", StringComparison.Ordinal)) throw new ArgumentException(Messages.Usage);
    using var shutdown = new RecordingShutdown();
    Timestamp.CheckConfiguration();
    string[] requiredPrograms = ["sha512sum", "openssl", "curl", "script", "setsid"];
    string[] unavailable = requiredPrograms.Where(name => Terminal.FindProgram(name) == null).ToArray();
    if (unavailable.Length != 0) throw new IOException(Messages.CannotExecute(string.Join(", ", unavailable)));
    string directory = Session.Create();
    var size = Terminal.Size() ?? (80, 24);
    var status = Terminal.CanShowStatus(size) ? new SessionStatus(Path.GetFileName(directory)) : null;
    var ptySize = (size.Width, status == null ? size.Height : size.Height - 1);
    string privateDirectory = Path.Combine(directory, Evidence.Private);
    Session.Write(privateDirectory, Evidence.TsaEndpoint, Timestamp.Authority + "\n");
    using var archive = EncryptedArchive.Start(directory);
    Action<string>? timestamped = status == null ? null : status.SetTimestamp;
    Action? checkpointFailed = status == null ? null : status.SetCheckpointError;
    using var proof = new Proof(directory, timestamped, checkpointFailed);
    Session.Write(privateDirectory, Evidence.Command, $"{Session.Quote(args[0])} [{string.Join(", ", args.Skip(1).Select(Session.Quote))}]\n");
    Console.Error.WriteLine(Messages.SessionStarted(directory));

    using var recorder = new Recorder(privateDirectory, ptySize, proof, archive);
    var clock = Stopwatch.StartNew();
    int code = 1;
    string? archiveFile = null;
    bool captured = false;
    try
    {
        code = status == null
            ? await Terminal.Run(args, size, recorder, shutdown)
            : await StatusTerminal.Run(args, size, recorder, shutdown, status);
        captured = true;
    }
    finally
    {
        bool saved = false;
        try
        {
            recorder.Finish();
            if (captured) archiveFile = archive?.Finish();
            saved = true;
        }
        finally
        {
            var elapsed = clock.Elapsed;
            FormattableString duration = elapsed.TotalSeconds >= 1
                ? (FormattableString)$"{elapsed.TotalSeconds:F1}s"
                : $"{elapsed.TotalMilliseconds:F1}ms";
            string summary = Messages.ExitSummary(code, duration.ToString(), Path.GetFileName(directory));
            Session.Write(privateDirectory, Evidence.Exit, FormattableString.Invariant($"exit code {code} after {duration}\n"));
            if (captured && saved) proof.Finish(directory, archiveFile);
            try { Console.Error.WriteLine($"[lyra] {summary}"); } catch (IOException) { }
        }
    }
    return shutdown.ExitCode == 0 ? code : shutdown.ExitCode;
}
catch (Exception error)
{
    Console.Error.WriteLine($"[lyra] {error.Message}");
    return 1;
}
