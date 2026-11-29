// These identifiers are part of the on-disk evidence format.
internal static class Evidence
{
    public const string Public = "public";
    public const string Private = "private";
    public const string Blocks = "blocks";
    public const string Proof = "proof";
    public const string FinalManifest = "final.sha512";
    public const string TsaEndpoint = "tsa-endpoint";
    public const string RedactionManifest = "redaction.sha512";
    public const string RedactionReason = "redaction.json";
    public const string SignedTools = "signed-tools";
    public const string TsaCertificates = "tsa-certificates.pem";
    public const string TsaTrust = "tsa-ca.pem";
    public const string PrivateManifest = "end-of-session.sha512";
    public const string Index = "index";
    public const string ArchiveSalt = "archive.salt";
    public const string Timing = "timing";
    public const string Output = "output.bin";
    public const string Salts = "salts.bin";
    public const string Cast = "session.cast";
    public const string Witness = "witness.bin";
    public const string Command = "command.txt";
    public const string Exit = "exit.txt";
    public const string Readme = "README.md";
    public const string Verifier = "verify.py";
    public const string ReceiptExtension = ".tsr";
    public const string LegacyIndexVersion = "lyra-final-v1";
    public const string CompactIndexVersion = "lyra-final-v4";
    public const string IntervalIndexVersion = "lyra-final-v3";
    public const string IntervalStatement = "lyra-interval-v1";
    public const string BlockStatement = "lyra-output-v1";
    public const string IndexVersion = "lyra-final-v2";

    public static (string DirectoryPath, bool IsExport) VerificationTarget(string path)
    {
        string directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(Messages.ExpectedDirectory);

        // A session's public directory authenticates the private transcript in its sibling.
        if (Path.GetFileName(directory) == Public && File.Exists(Path.Combine(directory, Index))
            && Directory.GetParent(directory) is { } parent && Directory.Exists(Path.Combine(parent.FullName, Private)))
            return (parent.FullName, false);

        // Prefer full session verification whenever private evidence is present.
        if (Directory.Exists(Path.Combine(directory, Private)) || Directory.Exists(Path.Combine(directory, "truth"))
            || File.Exists(Path.Combine(directory, Salts)))
            return (directory, false);

        // Current exports wrap their files in public/. Flat and older proof/ exports
        // keep the disclosure witness directly in the supplied directory.
        bool isExport = File.Exists(Path.Combine(directory, Public, Witness))
            || File.Exists(Path.Combine(directory, Witness));
        return (directory, isExport);
    }

    public static string PrivateDirectory(string session)
    {
        string directory = Path.Combine(session, Private);
        return Directory.Exists(directory) ? directory : session;
    }

    public static string PublicDirectory(string session)
    {
        string directory = Path.Combine(session, Public);
        return Directory.Exists(directory) ? directory : Path.Combine(session, Proof);
    }

    public static string BlockDirectory(string proof) =>
        Path.GetFileName(proof) == Public ? Path.Combine(proof, Blocks) : proof;

    public static string ManifestName(string session) =>
        PrivateDirectory(session) == session ? Path.Combine("truth", PrivateManifest) : PrivateManifest;
}
