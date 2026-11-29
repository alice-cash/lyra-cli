using System.Diagnostics;
using System.Reflection;

Messages.SelectLanguage();

if (args.Length == 0)
{
    Console.Error.WriteLine(Messages.Usage);
    return 2;
}

try
{
    if (args[0] == "--version")
    {
        if (args.Length != 1) throw new ArgumentException(Messages.Usage);
        string version = typeof(Program).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
        Console.WriteLine($"lyra {version.Split('+', 2)[0]}");
        return 0;
    }
    if (args[0] == "--find-tsa-server")
    {
        if (args.Length > 2) throw new ArgumentException(Messages.Usage);
        await TsaDiscovery.Find(args.ElementAtOrDefault(1));
        return 0;
    }
    if (args[0] == "--check")
    {
        bool ready = true;
        foreach (string program in new[] { "sha512sum", "openssl", "curl", "script", "setsid" })
        {
            bool found = Terminal.FindProgram(program) != null;
            Console.WriteLine($"{(found ? Messages.Found : Messages.Missing),-8}{program}");
            ready &= found;
        }
        return ready ? 0 : 1;
    }

    if (args[0] is "--verify" or "--verify-export")
    {
        if (args.Length != 2) throw new ArgumentException(Messages.ExpectedDirectory);
        var timestamps = new List<string>();
        try
        {
            Disclosure.Verify(args[1], args[0] == "--verify-export",
                (name, time) => timestamps.Add(Messages.VerifiedTimestamp(name, time)));
        }
        finally
        {
            foreach (string timestamp in timestamps) Console.WriteLine(timestamp);
        }
        Console.WriteLine(Messages.Verified);
        return 0;
    }
    if (args[0] == "--playback")
    {
        if (args.Length is < 2 or > 3) throw new ArgumentException(Messages.Usage);
        var saved = await Playback.Review(args[1], args.ElementAtOrDefault(2));
        if (saved != null) Console.WriteLine(Messages.SignedExport(saved));
        return 0;
    }
    if (args[0] == "--redact")
    {
        if (args.Length < 3) throw new ArgumentException(Messages.ExpectedExport);
        Disclosure.Export(args[1], args[2], args[3..]);
        Console.WriteLine(Messages.VerifiedExport);
        return 0;
    }
    bool proofFlag = args[0] is "--proof" or "--prove";
    bool discover = proofFlag && args.Length >= 2 && args[1] == "--find-tsa-server";
    bool prove = proofFlag || Environment.GetEnvironmentVariable("LYRA_TSA_URL") != null;
    if (discover) args = args[2..];
    else if (proofFlag) args = args[1..];
    if (args.Length == 0) throw new ArgumentException(Messages.ExpectedCommand);
    using var shutdown = new RecordingShutdown();
    if (discover) Timestamp.SessionEndpoint = await TsaDiscovery.Find(null, save: false);
    if (prove) Timestamp.CheckConfiguration();
    string directory = Session.Create();
    string privateDirectory = Path.Combine(directory, Evidence.Private);
    if (discover) Timestamp.SaveTrust(privateDirectory);
    if (prove) Session.Write(privateDirectory, Evidence.TsaEndpoint, Timestamp.Authority + "\n");
    using var archive = EncryptedArchive.Start(directory);
    using var proof = prove ? new Proof(directory) : null;
    Session.Write(privateDirectory, Evidence.Command, $"{Session.Quote(args[0])} [{string.Join(", ", args.Skip(1).Select(Session.Quote))}]\n");
    Console.Error.WriteLine(Messages.SessionStarted(directory));

    var size = Terminal.Size() ?? (80, 24);
    using var recorder = new Recorder(privateDirectory, size, proof, archive);
    var clock = Stopwatch.StartNew();
    int code = 1;
    string? archiveFile = null;
    bool captured = false;
    try
    {
        code = await Terminal.Run(args, size, recorder, shutdown);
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
            string summary = Messages.ExitSummary(code, duration.ToString());
            Session.Write(privateDirectory, Evidence.Exit, FormattableString.Invariant($"exit code {code} after {duration}\n"));
            if (proof == null) Session.Seal(privateDirectory);
            else if (captured && saved) proof.Finish(directory, archiveFile);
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
