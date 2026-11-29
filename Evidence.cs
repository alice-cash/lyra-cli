// These identifiers are part of the on-disk evidence format.
internal static class Evidence
{
    public const string Proof = "proof";
    public const string FinalManifest = "final.sha512";
    public const string PrivateManifest = "truth/end-of-session.sha512";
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
    public const string IntervalIndexVersion = "lyra-final-v3";
    public const string IntervalStatement = "lyra-interval-v1";
    public const string BlockStatement = "lyra-output-v1";
    public const string IndexVersion = "lyra-final-v2";
}
