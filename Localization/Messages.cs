using System.Globalization;
using System.Resources;
using System.Runtime.CompilerServices;

internal static class Messages
{
    private static readonly ResourceManager Catalog = new("lyra.Localization.Messages", typeof(Messages).Assembly);

    public static void SelectLanguage()
    {
        string? language = Environment.GetEnvironmentVariable("LYRA_LANGUAGE");
        if (string.IsNullOrWhiteSpace(language) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("LC_ALL")))
            language = Environment.GetEnvironmentVariable("LC_MESSAGES");
        if (string.IsNullOrWhiteSpace(language)) return;

        string name = language.Split('.', '@')[0].Replace('_', '-');
        try { CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(name); }
        catch (CultureNotFoundException) { CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture; }
    }

    public static string BundleReadmeResource => Get();

    private static string Get([CallerMemberName] string key = "") =>
        Catalog.GetString(key) ?? throw new MissingManifestResourceException(key);

    private static string Format(string key, params object[] values) =>
        string.Format(CultureInfo.CurrentCulture, Get(key), values);

    public static string Verified => Get();
    public static string VerifiedExport => Get();
    public static string ExpectedDirectory => Get();
    public static string ExpectedExport => Get();
    public static string BadIndex => Get();
    public static string BadTiming => Get();
    public static string ChangedTool(string path) => Format(nameof(ChangedTool), path);
    public static string WrongLength => Get();
    public static string WrongCount => Get();
    public static string BadDisclosure => Get();
    public static string BadEnding => Get();
    public static string BadCommitment => Get();
    public static string ChooseExport => Get();
    public static string ExistingExport => Get();
    public static string ArchiveConfig => Get();
    public static string ArchiveLocation => Get();
    public static string BadSalt => Get();
    public static string PlaybackFailed => Get();
    public static string PlaybackTerminalRequired => Get();
    public static string BadPlaybackState => Get();
    public static string PlaybackMarkStart => Get();
    public static string PlaybackMarkEnd => Get();
    public static string PlaybackPlayPauseRedact => Get();
    public static string PlaybackControlGlyphs => Get();
    public static string PlaybackControlDots => Get();
    public static string PlaybackSelectedRanges(int count) => Format(nameof(PlaybackSelectedRanges), count);
    public static string PlaybackFinishRedaction => Get();
    public static string PlaybackUndoQuit => Get();
    public static string PlaybackReason => Get();
    public static string PlaybackSearchPrompt => Get();
    public static string NoPreviousSearch => Get();
    public static string PlaybackSearchNotFound(string query) => Format(nameof(PlaybackSearchNotFound), query);
    public static string ProofIncomplete => Get();
    public static string NoHome => Get();
    public static string ScriptRequired => Get();
    public static string AuthorityConfig(string path) => Format(nameof(AuthorityConfig), path);
    public static string TrustConfig => Get();
    public static string HttpEndpointRequired => Get();
    public static string MissingCA => Get();
    public static string Integrity(string name) => Format(nameof(Integrity), name);
    public static string Range(string range) => Format(nameof(Range), range);
    public static string StartFailed(string program) => Format(nameof(StartFailed), program);
    public static string ArchiveFailed(string details) => Format(nameof(ArchiveFailed), details);
    public static string SessionStarted(string directory) => Format(nameof(SessionStarted), directory);
    public static string ExitSummary(int code, string duration, string sessionId) => Format(nameof(ExitSummary), code, duration, sessionId);
    public static string CheckpointInterval => Get();
    public static string CheckpointFailed(string details) => Format(nameof(CheckpointFailed), details);
    public static string SessionStatus(string state, string sessionId, string timestamp) =>
        Format(nameof(SessionStatus), state, sessionId, timestamp);
    public static string StatusRecording => Get();
    public static string StatusCheckpointError => Get();
    public static string StatusWaiting => Get();
    public static string StatusSessionInterrupted => Get();
    public static string BadConfig(string line) => Format(nameof(BadConfig), line);
    public static string CannotExecute(string program) => Format(nameof(CannotExecute), program);
    public static string ProgramFailed(string program, string details) => Format(nameof(ProgramFailed), program, details);
    public static string SignedExport(string path) => Format(nameof(SignedExport), path);
    public static string BadTimestamp => Get();
    public static string VerifiedTimestamp(string name, string time) => Format(nameof(VerifiedTimestamp), name, time);
    public static string CheckpointRange(string name, long start, long end) => Format(nameof(CheckpointRange), name, start, end);
    public static string ChangedByte(string checkpoint, long offset) => Format(nameof(ChangedByte), checkpoint, offset);
    public static string BadDisclosureAt(long offset) => Format(nameof(BadDisclosureAt), offset);
    public static string HelpExamples => Get();
    public static string Usage => Get();
}
