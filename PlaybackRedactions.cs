internal readonly record struct PlaybackRange(int Start, int End, string? Reason = null);

internal sealed class PlaybackRedactions
{
    private readonly List<PlaybackRange> ranges = [];
    private readonly List<PlaybackRange[]> operations = [];
    private PlaybackRange[] initialRanges = [];
    private bool initialized;

    public IReadOnlyList<PlaybackRange> Ranges => ranges;
    public bool HasChanges => !ranges.SequenceEqual(initialRanges);

    public void Initialize(IEnumerable<PlaybackRange> initial)
    {
        if (initialized) throw new InvalidOperationException();
        foreach (PlaybackRange range in initial)
        {
            if (range.Start < 0 || range.End <= range.Start ||
                (ranges.Count > 0 && range.Start < ranges[^1].End))
                throw new InvalidDataException(Messages.BadPlaybackState);
            ranges.Add(range);
        }
        initialRanges = ranges.ToArray();
        initialized = true;
    }

    public void Toggle(int start, int end)
    {
        var range = new PlaybackRange(Math.Min(start, end), Math.Max(start, end));
        if (range.Start == range.End) return;
        operations.Add(ranges.ToArray());
        Apply(range);
    }

    public bool Undo()
    {
        if (operations.Count == 0) return false;
        int last = operations.Count - 1;
        ranges.Clear();
        ranges.AddRange(operations[last]);
        operations.RemoveAt(last);
        return true;
    }

    public void AssignReasonToUnassigned(string reason)
    {
        if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException(Messages.BadPlaybackState);
        for (int i = 0; i < ranges.Count; i++)
            if (ranges[i].Reason == null)
                ranges[i] = ranges[i] with { Reason = reason };
    }

    private void Apply(PlaybackRange toggle)
    {
        int[] boundaries = ranges.SelectMany(range => new[] { range.Start, range.End })
            .Append(toggle.Start).Append(toggle.End).Distinct().Order().ToArray();
        var updated = new List<PlaybackRange>();
        for (int i = 0; i + 1 < boundaries.Length; i++)
        {
            int start = boundaries[i], end = boundaries[i + 1];
            PlaybackRange? selected = null;
            foreach (PlaybackRange range in ranges)
                if (range.Start <= start && range.End >= end)
                {
                    selected = range;
                    break;
                }
            bool toggled = start >= toggle.Start && end <= toggle.End;
            if (selected.HasValue == toggled) continue;

            string? reason = selected?.Reason;
            if (updated.Count > 0 && updated[^1].End == start && updated[^1].Reason == reason)
                updated[^1] = updated[^1] with { End = end };
            else
                updated.Add(new PlaybackRange(start, end, reason));
        }
        ranges.Clear();
        ranges.AddRange(updated);
    }
}
