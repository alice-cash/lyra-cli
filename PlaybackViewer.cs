using System.Diagnostics;
using System.Globalization;
using System.Text;

internal static class PlaybackViewer
{
    public static PlaybackSelection? Run(PlaybackTimeline timeline, PlaybackRedactions redactions)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
            throw new IOException(Messages.PlaybackTerminalRequired);

        int cursor = 0;
        int? anchor = null;
        bool selecting = false;
        int eventIndex = 0;
        double position = 0;
        double playbackStart = 0;
        Stopwatch? playbackClock = null;
        string? lastSearch = null;
        string? notice = null;
        int? searchStart = null;
        int searchLength = 0;
        bool showControlGlyphs = false;

        int MoveToColumn(int row, int column) =>
            showControlGlyphs
                ? timeline.MoveToDisplayColumn(row, column, compactEscapeSequences: true)
                : timeline.MoveToColumn(row, column);

        void MoveSearch(string query, bool forward)
        {
            playbackClock = null;
            int? match = forward
                ? timeline.FindNext(query, cursor)
                : timeline.FindPrevious(query, cursor);
            if (match == null)
            {
                searchStart = null;
                notice = Messages.PlaybackSearchNotFound(DisplayReason(query));
                return;
            }

            cursor = match.Value;
            searchStart = cursor;
            searchLength = query.EnumerateRunes().Count();
            eventIndex = timeline.EventAtOrAfter(cursor);
            position = eventIndex > 0 ? timeline.Events[eventIndex - 1].Milliseconds : 0;
        }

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

                Draw(timeline, cursor, anchor, selecting, redactions.Ranges,
                    searchStart, searchLength, notice, showControlGlyphs);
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
                notice = null;

                if (key.Key == ConsoleKey.Q) return null;
                if (key.KeyChar == '/')
                {
                    playbackClock = null;
                    string? query = ReadInput(Messages.PlaybackSearchPrompt);
                    if (query == null) continue;
                    if (query.Length > 0) lastSearch = query;
                    if (lastSearch == null)
                    {
                        notice = Messages.NoPreviousSearch;
                        continue;
                    }
                    MoveSearch(lastSearch, forward: true);
                    continue;
                }
                if (key.Key == ConsoleKey.N)
                {
                    playbackClock = null;
                    if (lastSearch == null)
                    {
                        notice = Messages.NoPreviousSearch;
                        continue;
                    }
                    MoveSearch(lastSearch, forward: key.KeyChar != 'N');
                    continue;
                }
                if (key.Key == ConsoleKey.V)
                {
                    showControlGlyphs = !showControlGlyphs;
                    continue;
                }
                if (key.Key == ConsoleKey.U && selecting)
                {
                    redactions.Undo();
                    continue;
                }
                if (key.Key == ConsoleKey.Escape)
                {
                    if (selecting)
                    {
                        if (redactions.Ranges.Count > 0)
                            return GetSelection();
                        if (redactions.HasChanges)
                            return new PlaybackSelection(null);
                    }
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
                            redactions.Toggle(anchor.Value, cursor);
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
                    int column = showControlGlyphs
                        ? timeline.DisplayColumnAt(cursor, compactEscapeSequences: true)
                        : timeline.ColumnAt(cursor);
                    int page = Math.Max(1, Console.WindowHeight - 2);
                    cursor = key.Key switch
                    {
                        ConsoleKey.LeftArrow => Math.Max(0, cursor - 1),
                        ConsoleKey.RightArrow => Math.Min(timeline.Length, cursor + 1),
                        ConsoleKey.Home => 0,
                        ConsoleKey.End => timeline.Length,
                        ConsoleKey.UpArrow => MoveToColumn(Math.Max(0, row - 1), column),
                        ConsoleKey.DownArrow => MoveToColumn(Math.Min(timeline.LineCount - 1, row + 1), column),
                        ConsoleKey.PageUp => MoveToColumn(Math.Max(0, row - page), column),
                        ConsoleKey.PageDown => MoveToColumn(Math.Min(timeline.LineCount - 1, row + page), column),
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

    private static PlaybackSelection GetSelection() => new(ReadReason());

    private static void Draw(PlaybackTimeline timeline, int cursor, int? anchor, bool selecting,
        IReadOnlyList<PlaybackRange> selections, int? searchStart, int searchLength, string? notice,
        bool showControlGlyphs)
    {
        int width = Math.Max(1, Console.WindowWidth);
        int height = Math.Max(1, Console.WindowHeight);
        int row = timeline.RowAt(cursor);
        int column = showControlGlyphs
            ? timeline.DisplayColumnAt(cursor, compactEscapeSequences: true)
            : timeline.ColumnAt(cursor);
        int page = Math.Max(1, height - 2);
        int top = Math.Max(0, row - page / 2);
        int left = Math.Max(0, column - Math.Max(1, width / 2));
        int low = Math.Min(cursor, anchor ?? cursor);
        int high = Math.Max(cursor, anchor ?? cursor);

        Console.Write("\u001b[H\u001b[2J");
        for (int y = 0; y < page && top + y < timeline.LineCount; y++)
        {
            int line = top + y;
            Console.Write($"\u001b[{y + 1};1H");
            int? style = null;
            int at = timeline.MoveToDisplayColumn(line, left, showControlGlyphs);
            int displayColumn = left;
            int lineEnd = timeline.LineEnd(line);
            while (at < lineEnd && displayColumn < left + width - 1)
            {
                int next = Math.Min(lineEnd, timeline.DisplayEndAt(at, showControlGlyphs));
                bool selected = (at < high && next > low) ||
                    selections.Any(range => at < range.End && next > range.Start);
                bool searched = searchStart is { } matchStart &&
                    at < matchStart + searchLength && next > matchStart;
                int currentStyle = (selected ? 1 : 0) | (searched ? 2 : 0);
                if (style != currentStyle)
                {
                    Console.Write(currentStyle switch
                    {
                        1 => "\u001b[7m",
                        2 => "\u001b[4m",
                        3 => "\u001b[7;4m",
                        _ => "\u001b[0m"
                    });
                    style = currentStyle;
                }
                Console.Write(timeline.DisplayCharacterAt(at, showControlGlyphs));
                at = next;
                displayColumn++;
            }
            Console.Write("\u001b[0m\u001b[K");
        }

        string status = selecting
            ? anchor == null ? Messages.PlaybackMarkStart : Messages.PlaybackMarkEnd
            : Messages.PlaybackPlayPauseRedact;
        string selectedStatus = Messages.PlaybackSelectedRanges(selections.Count);
        foreach (PlaybackRange range in selections)
        {
            if (cursor >= range.Start && cursor < range.End && range.Reason is { } reason)
            {
                selectedStatus += " - " + DisplayReason(reason);
                break;
            }
        }
        string footer = selecting
            ? $"{status}   {Messages.PlaybackFinishRedaction}   {selectedStatus}   {Messages.PlaybackUndoQuit}"
            : $"{status} {(showControlGlyphs ? Messages.PlaybackControlDots : Messages.PlaybackControlGlyphs)} {selectedStatus}";
        if (notice != null) footer = DisplayReason(notice);
        Console.Write($"\u001b[{height};1H{Clip(footer, Math.Max(1, width - 1))}\u001b[K");
        int screenRow = Math.Clamp(row - top, 0, height - 1);
        int screenColumn = Math.Clamp(column - left, 0, width - 1);
        Console.Write($"\u001b[?25h\u001b[{screenRow + 1};{screenColumn + 1}H");
    }

    private static string? ReadReason() => ReadInput(Messages.PlaybackReason)?.Trim();

    private static string? ReadInput(string prompt)
    {
        var input = new StringBuilder();
        while (true)
        {
            Console.Write("\u001b[2J\u001b[H\u001b[?25h");
            Console.WriteLine(prompt);
            Console.Write(input);
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Escape) return null;
            if (key.Key == ConsoleKey.Enter) return input.ToString();
            if (key.Key == ConsoleKey.Backspace)
            {
                if (input.Length > 0)
                {
                    int removeAt = input.Length - 1;
                    if (char.IsLowSurrogate(input[removeAt]) && removeAt > 0 &&
                        char.IsHighSurrogate(input[removeAt - 1]))
                        removeAt--;
                    input.Remove(removeAt, input.Length - removeAt);
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                string candidate = input.ToString() + key.KeyChar;
                if (Encoding.UTF8.GetByteCount(candidate) <= PlaybackStateStore.MaximumReasonBytes)
                    input.Append(key.KeyChar);
            }
        }
    }

    private static string DisplayReason(string reason)
    {
        var display = new StringBuilder();
        foreach (Rune rune in reason.EnumerateRunes())
        {
            UnicodeCategory category = Rune.GetUnicodeCategory(rune);
            if (rune.Value != ' ' && category is (
                UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or
                UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or
                UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or
                UnicodeCategory.SpaceSeparator))
                display.Append('·');
            else
                display.Append(rune);
        }
        return display.ToString();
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
