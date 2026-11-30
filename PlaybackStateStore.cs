using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

internal static class PlaybackStateStore
{
    private const int FormatVersion = 1;
    public const int MaximumReasonBytes = 1024;
    private sealed record SavedRange(long Offset, long Length, string? Reason = null);
    private sealed record SavedState(int Version, string SessionId, SavedRange[]? Ranges);

    public static string PathForSession(string session, string sessionId)
    {
        string home = Environment.GetEnvironmentVariable("HOME") ?? throw new IOException(Messages.NoHome);
        return PathForSession(session, sessionId, home);
    }

    public static string PathForSession(string session, string sessionId, string home)
    {
        string identity = Path.TrimEndingDirectorySeparator(Path.GetFullPath(session)) + "\0" + sessionId;
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes(identity));
        return Path.Combine(Path.GetFullPath(home), ".local/share/lyra/playback-state",
            Convert.ToHexString(key).ToLowerInvariant() + ".json");
    }

    public static PlaybackRedactions Load(string path, PlaybackTimeline timeline, string sessionId)
    {
        var redactions = new PlaybackRedactions();
        if (!File.Exists(path))
        {
            redactions.Initialize([]);
            return redactions;
        }

        SavedState? state;
        try { state = JsonSerializer.Deserialize<SavedState>(File.ReadAllBytes(path)); }
        catch (JsonException error) { throw new InvalidDataException(Messages.BadPlaybackState, error); }
        if (state?.Version != FormatVersion || state.SessionId != sessionId || state.Ranges == null)
            throw new InvalidDataException(Messages.BadPlaybackState);

        var ranges = new List<PlaybackRange>();
        long previousEnd = -1;
        foreach (SavedRange? saved in state.Ranges)
        {
            if (saved == null || (saved.Reason != null &&
                (string.IsNullOrWhiteSpace(saved.Reason) ||
                 Encoding.UTF8.GetByteCount(saved.Reason) > MaximumReasonBytes ||
                 saved.Reason.Any(char.IsControl))))
                throw new InvalidDataException(Messages.BadPlaybackState);
            (long offset, long length) parsed;
            try
            {
                parsed = Transcript.ParseRange(
                    FormattableString.Invariant($"{saved.Offset}:{saved.Length}"), timeline.ByteLength);
            }
            catch (ArgumentException error)
            {
                throw new InvalidDataException(Messages.BadPlaybackState, error);
            }
            long end = checked(parsed.offset + parsed.length);
            if (parsed.offset < previousEnd)
                throw new InvalidDataException(Messages.BadPlaybackState);
            ranges.Add(new PlaybackRange(
                timeline.CharacterPositionAtByteOffset(parsed.offset),
                timeline.CharacterPositionAtByteOffset(end),
                saved.Reason));
            previousEnd = end;
        }
        redactions.Initialize(ranges);
        return redactions;
    }

    public static string[] ToExportSpecs(PlaybackTimeline timeline, IReadOnlyList<PlaybackRange> ranges,
        string fallbackReason)
    {
        return ranges.Select(range =>
        {
            string reason = range.Reason ?? fallbackReason;
            if (string.IsNullOrWhiteSpace(reason)) throw new InvalidDataException(Messages.BadPlaybackState);
            return FormattableString.Invariant(
                $"{timeline.ByteOffsetAt(range.Start)}:{timeline.ByteOffsetAt(range.End) - timeline.ByteOffsetAt(range.Start)}:{reason}");
        })
            .ToArray();
    }

    public static void Save(string path, PlaybackTimeline timeline, IReadOnlyList<PlaybackRange> ranges,
        string sessionId)
    {
        if (ranges.Count == 0)
        {
            if (File.Exists(path)) File.Delete(path);
            return;
        }

        string directory = Path.GetDirectoryName(path) ?? throw new ArgumentException(Messages.BadPlaybackState);
        Directory.CreateDirectory(directory,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var saved = ranges.Select(range => new SavedRange(
            timeline.ByteOffsetAt(range.Start),
            timeline.ByteOffsetAt(range.End) - timeline.ByteOffsetAt(range.Start),
            range.Reason)).ToArray();
        try
        {
            using (var stream = new FileStream(temporary, new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
            }))
            {
                stream.Write(JsonSerializer.SerializeToUtf8Bytes(new SavedState(FormatVersion, sessionId, saved)));
                stream.Flush(true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }
}
