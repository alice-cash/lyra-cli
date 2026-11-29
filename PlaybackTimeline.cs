using System.Buffers;
using System.Globalization;
using System.Text;

internal readonly record struct PlaybackEvent(long Milliseconds, int Position);

internal sealed class PlaybackTimeline
{
    private readonly Rune[] characters;
    private readonly bool[] printable;
    private readonly long[] byteOffsets;
    private readonly int[] lines;
    private readonly PlaybackEvent[] events;

    public int Length => characters.Length;
    public IReadOnlyList<PlaybackEvent> Events => events;
    public int LineCount => lines.Length;
    public Rune CharacterAt(int position) => characters[position];
    public bool IsPrintableAt(int position) => printable[position];
    public long ByteOffsetAt(int position) => byteOffsets[position];

    private PlaybackTimeline(byte[] raw, IEnumerable<(long Milliseconds, long ByteEnd)> outputEvents)
    {
        var decoded = new List<Rune>(raw.Length);
        var visible = new List<bool>(raw.Length);
        var offsets = new List<long>(raw.Length + 1) { 0 };
        var lineStarts = new List<int> { 0 };
        int bytePosition = 0;
        while (bytePosition < raw.Length)
        {
            OperationStatus status = Rune.DecodeFromUtf8(raw.AsSpan(bytePosition), out Rune rune, out int consumed);
            bool valid = status == OperationStatus.Done;
            if (!valid)
            {
                rune = Rune.ReplacementChar;
                consumed = 1;
            }
            decoded.Add(rune);
            visible.Add(valid && IsPrintable(rune));
            bytePosition += consumed;
            offsets.Add(bytePosition);
            if (rune.Value == '\n') lineStarts.Add(decoded.Count);
        }

        characters = decoded.ToArray();
        printable = visible.ToArray();
        byteOffsets = offsets.ToArray();
        lines = lineStarts.ToArray();
        events = outputEvents.Select(item =>
        {
            if (item.ByteEnd < 0 || item.ByteEnd > raw.Length)
                throw new InvalidDataException(Messages.BadTiming);
            return new PlaybackEvent(item.Milliseconds, LowerBound(byteOffsets, item.ByteEnd));
        }).ToArray();
    }

    public static PlaybackTimeline Load(string outputPath, string timingPath)
    {
        byte[] raw = File.ReadAllBytes(outputPath);
        var outputEvents = new List<(long Milliseconds, long ByteEnd)>();
        if (File.Exists(timingPath))
        {
            long byteEnd = 0;
            bool header = true;
            foreach (string line in File.ReadLines(timingPath))
            {
                if (header)
                {
                    header = false;
                    continue;
                }

                string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2 || fields[1] != "o") continue;
                if (fields.Length != 3 ||
                    !long.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out long elapsed) ||
                    !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out long count) ||
                    elapsed < 0 || count <= 0)
                    throw new InvalidDataException(Messages.BadTiming);
                byteEnd = checked(byteEnd + count);
                if (byteEnd > raw.Length) throw new InvalidDataException(Messages.BadTiming);
                outputEvents.Add((elapsed, byteEnd));
            }
        }
        return new PlaybackTimeline(raw, outputEvents);
    }

    public int RowAt(int position) => UpperBound(lines, position) - 1;

    public int ColumnAt(int position)
    {
        int row = RowAt(position);
        return position - lines[row];
    }

    public int LineStart(int row) => lines[row];

    public int LineEnd(int row) =>
        row + 1 < lines.Length ? lines[row + 1] - 1 : characters.Length;

    public int MoveToColumn(int row, int column) =>
        Math.Min(LineEnd(row), lines[row] + column);

    public int EventAtOrAfter(int position)
    {
        int low = 0, high = events.Length;
        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (events[middle].Position <= position) low = middle + 1;
            else high = middle;
        }
        return low;
    }

    private static int LowerBound(long[] values, long value)
    {
        int low = 0, high = values.Length;
        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (values[middle] < value) low = middle + 1;
            else high = middle;
        }
        return low;
    }

    private static int UpperBound(int[] values, int value)
    {
        int low = 0, high = values.Length;
        while (low < high)
        {
            int middle = low + (high - low) / 2;
            if (values[middle] <= value) low = middle + 1;
            else high = middle;
        }
        return low;
    }

    private static bool IsPrintable(Rune character)
    {
        if (character.Value == ' ') return true;
        return Rune.GetUnicodeCategory(character) is not (
            UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or
            UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or
            UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or
            UnicodeCategory.SpaceSeparator);
    }
}
