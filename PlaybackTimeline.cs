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
    public long ByteLength => byteOffsets[^1];
    public IReadOnlyList<PlaybackEvent> Events => events;
    public int LineCount => lines.Length;
    public Rune CharacterAt(int position) => characters[position];
    public bool IsPrintableAt(int position) => printable[position];
    public long ByteOffsetAt(int position) => byteOffsets[position];

    public string DisplayCharacterAt(int position, bool showControlGlyphs)
    {
        Rune character = characters[position];
        if (printable[position]) return character.ToString();
        if (!showControlGlyphs) return "·";

        int value = character.Value;
        if (value == 0x1b && DisplayEndAt(position, true) > position + 1) return "◇";
        if (value == '\b' || value == '\u007f') return "⌫";
        if (value is >= 0 and <= 0x1f) return new Rune(0x2400 + value).ToString();
        return "·";
    }

    public int DisplayEndAt(int position, bool compactEscapeSequences) =>
        compactEscapeSequences ? EscapeSequenceEndAt(position) : position + 1;

    public int DisplayColumnAt(int position, bool compactEscapeSequences)
    {
        int current = LineStart(RowAt(position));
        int column = 0;
        while (current < position)
        {
            int next = DisplayEndAt(current, compactEscapeSequences);
            if (next > position) break;
            current = next;
            column++;
        }
        return column;
    }

    public int MoveToDisplayColumn(int row, int column, bool compactEscapeSequences)
    {
        int position = LineStart(row);
        int end = LineEnd(row);
        while (position < end && column > 0)
        {
            position = Math.Min(end, DisplayEndAt(position, compactEscapeSequences));
            column--;
        }
        return position;
    }

    public int CharacterPositionAtByteOffset(long offset)
    {
        int position = LowerBound(byteOffsets, offset);
        if (position == byteOffsets.Length || byteOffsets[position] != offset)
            throw new InvalidDataException(Messages.BadPlaybackState);
        return position;
    }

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

    public int? FindNext(string query, int cursor)
    {
        Rune[] pattern = query.EnumerateRunes().ToArray();
        if (pattern.Length == 0) return null;
        int first = cursor >= characters.Length ? characters.Length : cursor + 1;
        for (int position = first; position + pattern.Length <= characters.Length; position++)
            if (Matches(position, pattern)) return position;
        for (int position = 0; position < first && position + pattern.Length <= characters.Length; position++)
            if (Matches(position, pattern)) return position;
        return null;
    }

    public int? FindPrevious(string query, int cursor)
    {
        Rune[] pattern = query.EnumerateRunes().ToArray();
        if (pattern.Length == 0) return null;
        int last = characters.Length - pattern.Length;
        for (int position = Math.Min(cursor - 1, last); position >= 0; position--)
            if (Matches(position, pattern)) return position;
        for (int position = last; position >= cursor && position >= 0; position--)
            if (Matches(position, pattern)) return position;
        return null;
    }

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

    private bool Matches(int position, Rune[] pattern)
    {
        for (int i = 0; i < pattern.Length; i++)
            if (characters[position + i] != pattern[i]) return false;
        return true;
    }

    private int EscapeSequenceEndAt(int position)
    {
        if (characters[position].Value != 0x1b || position + 1 >= characters.Length)
            return position + 1;

        int introducer = characters[position + 1].Value;
        if (introducer == '[')
        {
            int current = position + 2;
            while (current < characters.Length)
            {
                int value = characters[current].Value;
                if (value is >= 0x40 and <= 0x7e) return current + 1;
                if (value is < 0x20 or > 0x3f) return position + 1;
                current++;
            }
            return position + 1;
        }

        if (introducer is ']' or 'P' or 'X' or '^' or '_')
        {
            for (int current = position + 2; current < characters.Length; current++)
            {
                int value = characters[current].Value;
                if ((introducer == ']' && value == 0x07) ||
                    (value == 0x1b && current + 1 < characters.Length &&
                     characters[current + 1].Value == '\\'))
                    return value == 0x07 ? current + 1 : current + 2;
            }
            return position + 1;
        }

        return introducer is >= 0x30 and <= 0x7e ? position + 2 : position + 1;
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
