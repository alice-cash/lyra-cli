using System.Diagnostics;
using System.Globalization;
using System.Text;

internal static class PlaybackViewer
{
    private readonly record struct CharacterRange(int Start, int End);

    public static PlaybackSelection? Run(PlaybackTimeline timeline)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
            throw new IOException(Messages.PlaybackTerminalRequired);

        var selections = new List<CharacterRange>();
        int cursor = 0;
        int? anchor = null;
        bool selecting = false;
        int eventIndex = 0;
        double position = 0;
        double playbackStart = 0;
        Stopwatch? playbackClock = null;
        Console.Write("\u001b[?1049h\u001b[?25l");
        try
        {
            while (true)
            {
                if (playbackClock != null)
                {
                    position = playbackStart + playbackClock.Elapsed.TotalMilliseconds;
                    while (eventIndex < timeline.Events.Count &&
                           timeline.Events[eventIndex].Milliseconds <= position)
                    {
                        cursor = timeline.Events[eventIndex].Position;
                        eventIndex++;
                    }
                    if (eventIndex == timeline.Events.Count) playbackClock = null;
                }

                Draw(timeline, cursor, anchor, selecting, selections);
                ConsoleKeyInfo key;
                if (playbackClock == null)
                {
                    key = Console.ReadKey(intercept: true);
                }
                else if (Console.KeyAvailable)
                {
                    key = Console.ReadKey(intercept: true);
                }
                else
                {
                    Thread.Sleep(40);
                    continue;
                }

                if (key.Key == ConsoleKey.Q) return null;
                if (key.Key == ConsoleKey.U && selections.Count > 0)
                {
                    selections.RemoveAt(selections.Count - 1);
                    continue;
                }
                if (key.Key == ConsoleKey.Enter && selections.Count > 0)
                {
                    playbackClock = null;
                    if (!Confirm(Messages.PlaybackExportConfirmation(selections.Count))) continue;
                    Console.Write("\u001b[2J\u001b[H\u001b[?25h");
                    Console.WriteLine(Messages.PlaybackReason);
                    string? reason = Console.ReadLine()?.Trim();
                    if (!string.IsNullOrWhiteSpace(reason))
                    {
                        string[] ranges = selections.Select(range =>
                            FormattableString.Invariant(
                                $"{timeline.ByteOffsetAt(range.Start)}:{timeline.ByteOffsetAt(range.End) - timeline.ByteOffsetAt(range.Start)}"))
                            .ToArray();
                        return new PlaybackSelection(ranges, reason);
                    }
                    return null;
                }
                if (key.Key == ConsoleKey.Escape)
                {
                    selecting = false;
                    anchor = null;
                    playbackClock = null;
                    continue;
                }
                if (key.Key == ConsoleKey.R)
                {
                    selecting = true;
                    anchor = null;
                    playbackClock = null;
                    continue;
                }
                if (key.Key == ConsoleKey.Spacebar)
                {
                    if (selecting)
                    {
                        if (anchor == null)
                        {
                            anchor = cursor;
                        }
                        else
                        {
                            int low = Math.Min(cursor, anchor.Value);
                            int high = Math.Max(cursor, anchor.Value);
                            if (high > low && Confirm(Messages.PlaybackRedactConfirmation(
                                    timeline.ByteOffsetAt(high) - timeline.ByteOffsetAt(low))))
                            {
                                selections.Add(new CharacterRange(low, high));
                                selecting = false;
                            }
                            anchor = null;
                        }
                    }
                    else if (playbackClock != null)
                    {
                        playbackClock = null;
                    }
                    else if (timeline.Events.Count > 0)
                    {
                        if (eventIndex == timeline.Events.Count)
                        {
                            eventIndex = 0;
                            cursor = 0;
                            position = 0;
                        }
                        playbackStart = position;
                        playbackClock = Stopwatch.StartNew();
                    }
                    continue;
                }

                if (key.Key is ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.Home or
                    ConsoleKey.End or ConsoleKey.UpArrow or ConsoleKey.DownArrow or
                    ConsoleKey.PageUp or ConsoleKey.PageDown)
                {
                    playbackClock = null;
                    int row = timeline.RowAt(cursor);
                    int column = timeline.ColumnAt(cursor);
                    int page = Math.Max(1, Console.WindowHeight - 2);
                    cursor = key.Key switch
                    {
                        ConsoleKey.LeftArrow => Math.Max(0, cursor - 1),
                        ConsoleKey.RightArrow => Math.Min(timeline.Length, cursor + 1),
                        ConsoleKey.Home => 0,
                        ConsoleKey.End => timeline.Length,
                        ConsoleKey.UpArrow => timeline.MoveToColumn(Math.Max(0, row - 1), column),
                        ConsoleKey.DownArrow => timeline.MoveToColumn(Math.Min(timeline.LineCount - 1, row + 1), column),
                        ConsoleKey.PageUp => timeline.MoveToColumn(Math.Max(0, row - page), column),
                        ConsoleKey.PageDown => timeline.MoveToColumn(Math.Min(timeline.LineCount - 1, row + page), column),
                        _ => cursor
                    };
                    eventIndex = timeline.EventAtOrAfter(cursor);
                    position = eventIndex > 0 ? timeline.Events[eventIndex - 1].Milliseconds : 0;
                }
            }
        }
        finally
        {
            Console.Write("\u001b[0m\u001b[?25h\u001b[?1049l");
        }
    }

    private static bool Confirm(string message)
    {
        Console.Write("\u001b[2J\u001b[H\u001b[?25h");
        Console.Write(Clip(message + " ", Math.Max(1, Console.WindowWidth - 1)));
        bool confirmed = Console.ReadKey(intercept: true).KeyChar is 'y' or 'Y' or 's' or 'S';
        Console.Write("\u001b[?25l");
        return confirmed;
    }

    private static void Draw(PlaybackTimeline timeline, int cursor, int? anchor, bool selecting,
        IReadOnlyList<CharacterRange> selections)
    {
        int width = Math.Max(1, Console.WindowWidth);
        int height = Math.Max(1, Console.WindowHeight);
        int row = timeline.RowAt(cursor);
        int column = timeline.ColumnAt(cursor);
        int page = Math.Max(1, height - 2);
        int top = Math.Max(0, row - page / 2);
        int left = Math.Max(0, column - Math.Max(1, width / 2));
        int low = Math.Min(cursor, anchor ?? cursor);
        int high = Math.Max(cursor, anchor ?? cursor);

        Console.Write("\u001b[H\u001b[2J");
        for (int y = 0; y < page && top + y < timeline.LineCount; y++)
        {
            int line = top + y;
            int start = timeline.LineStart(line) + left;
            int end = Math.Min(timeline.LineEnd(line), start + width - 1);
            Console.Write($"\u001b[{y + 1};1H");
            bool? highlighted = null;
            for (int at = start; at < end; at++)
            {
                bool selected = (at >= low && at < high) ||
                    selections.Any(range => at >= range.Start && at < range.End);
                if (highlighted != selected)
                {
                    Console.Write(selected ? "\u001b[7m" : "\u001b[27m");
                    highlighted = selected;
                }
                Rune character = timeline.CharacterAt(at);
                Console.Write(timeline.IsPrintableAt(at) ? character.ToString() : "·");
            }
            Console.Write("\u001b[0m\u001b[K");
        }

        string status = selecting
            ? anchor == null ? Messages.PlaybackMarkStart : Messages.PlaybackConfirmSelection
            : Messages.PlaybackPlayPauseRedact;
        string footer = $"{status}   {Messages.PlaybackExport(selections.Count)}   {Messages.PlaybackUndoQuit}";
        Console.Write($"\u001b[{height};1H{Clip(footer, Math.Max(1, width - 1))}\u001b[K");
        int screenRow = Math.Clamp(row - top, 0, height - 1);
        int screenColumn = Math.Clamp(column - left, 0, width - 1);
        Console.Write($"\u001b[?25h\u001b[{screenRow + 1};{screenColumn + 1}H");
    }

    private static string Clip(string value, int width)
    {
        var clipped = new StringBuilder();
        int count = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            if (count++ >= width) break;
            clipped.Append(rune);
        }
        return clipped.ToString();
    }
}
