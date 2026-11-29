using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("linux")]

byte[] seed = Enumerable.Range(0, Merkle.SaltSize).Select(value => (byte)value).ToArray();
byte[] original = "abcde"u8.ToArray();
bool[] mixed = [false, true, true, false, true];
int failures = 0;

Run("Merkle split at power-of-two boundaries", () =>
{
    foreach (var (count, expected) in new[] { (2, 1), (3, 2), (4, 2), (5, 4), (4096, 2048) })
        Check(Merkle.Split(count) == expected, $"Wrong split for {count} leaves");
});

Run("Independent HMAC and Merkle test vector", () =>
{
    byte[] expected = Convert.FromHexString("092A61445640238D956DCA2B793126289EEC1B6DA546E01FA8BECCCEC90F996B");
    Check(SeedWitness.Root(original, seed).SequenceEqual(expected), "Root differs from test vector");
    using var privateSeeds = new MemoryStream(seed);
    using var originalBytes = new MemoryStream(original);
    Check(SeedWitness.Read(originalBytes, privateSeeds, original.Length, false).SequenceEqual(expected),
        "Private verification differs from test vector");
});

Run("A fully visible block stores one seed", () =>
{
    byte[] block = new byte[Merkle.BlockSize];
    byte[] witness = Encode(block, new bool[block.Length]);
    Check(witness.Length == 33 && witness[0] == 1 && witness[1..].SequenceEqual(seed),
        "Expected a single visible-subtree record");
    Check(Decode(block, witness).SequenceEqual(SeedWitness.Root(block, seed)), "Visible block root mismatch");
});

Run("A fully hidden block stores one commitment", () =>
{
    bool[] hidden = Enumerable.Repeat(true, original.Length).ToArray();
    byte[] root = SeedWitness.Root(original, seed);
    byte[] witness = Encode(original, hidden);
    Check(witness.Length == 33 && witness[0] == 0 && witness[1..].SequenceEqual(root),
        "Expected a single hidden-subtree record");
    Check(Decode("*****"u8.ToArray(), witness).SequenceEqual(root), "Hidden block root mismatch");
});

Run("Mixed redactions preserve the root and detect changed visible bytes", () =>
{
    byte[] witness = Encode(original, mixed);
    byte[] root = SeedWitness.Root(original, seed);
    Check(witness[0] == 2 && Decode("a**d*"u8.ToArray(), witness).SequenceEqual(root), "Mixed root mismatch");
    Check(!Decode("x**d*"u8.ToArray(), witness).SequenceEqual(root), "Change before redaction accepted");
    Check(!Decode("a**x*"u8.ToArray(), witness).SequenceEqual(root), "Change after redaction accepted");
});

Run("Malformed witnesses and edited redaction markers are rejected", () =>
{
    byte[] witness = Encode(original, mixed);
    Reject<InvalidDataException>(() => Decode("ab*d*"u8.ToArray(), witness));
    Reject<InvalidDataException>(() => Decode(original, [99]));
    Reject<InvalidDataException>(() => Decode([(byte)'a'], [2]));
    Reject<EndOfStreamException>(() => Decode("a**d*"u8.ToArray(), witness[..^1]));
    Reject<EndOfStreamException>(() =>
    {
        using var shortOutput = new MemoryStream([0]);
        using var encoded = new MemoryStream(witness);
        SeedWitness.Read(shortOutput, encoded, original.Length, true);
    });
});

Run("Playback preserves transcript byte offsets and timing", () =>
{
    string directory = Path.Combine(Path.GetTempPath(), "lyra-playback-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(directory);
    try
    {
        string output = Path.Combine(directory, "output.bin");
        string timing = Path.Combine(directory, "timing");
        File.WriteAllBytes(output, [(byte)'A', 0xc3, 0xa9, (byte)'\n', 0xff, 0xef, 0xbf, 0xbd]);
        File.WriteAllText(timing, "0 80 24\n0 o 1\n10 o 2\n");
        var timeline = PlaybackTimeline.Load(output, timing);
        Check(timeline.Length == 5, "Transcript was not decoded into Unicode scalar values");
        Check(timeline.ByteOffsetAt(0) == 0 && timeline.ByteOffsetAt(1) == 1 &&
              timeline.ByteOffsetAt(2) == 3 && timeline.ByteOffsetAt(3) == 4 &&
              timeline.ByteOffsetAt(4) == 5 && timeline.ByteOffsetAt(5) == 8,
            "Unicode positions do not map to original byte offsets");
        Check(!timeline.IsPrintableAt(3) && timeline.IsPrintableAt(4),
            "Invalid UTF-8 bytes should be represented differently from a valid replacement character");
        Check(timeline.Events.SequenceEqual([new PlaybackEvent(0, 1), new PlaybackEvent(10, 2)]),
            "Playback timing events were mapped to the wrong transcript positions");
        Check(timeline.RowAt(3) == 1 && timeline.ColumnAt(3) == 0 &&
              timeline.LineEnd(0) == 2 && timeline.MoveToColumn(1, 1) == 4,
            "Playback line navigation is incorrect");
        Check(timeline.EventAtOrAfter(1) == 1 && timeline.EventAtOrAfter(2) == 2,
            "Seeking did not find the next output event");
    }
    finally
    {
        Directory.Delete(directory, recursive: true);
    }
});

return failures == 0 ? 0 : 1;

byte[] Encode(byte[] data, bool[] hidden)
{
    using var stream = new MemoryStream();
    SeedWitness.Write(stream, data, hidden, seed);
    return stream.ToArray();
}

static byte[] Decode(byte[] data, byte[] witness)
{
    using var output = new MemoryStream(data);
    using var encoded = new MemoryStream(witness);
    byte[] root = SeedWitness.Read(output, encoded, data.Length, true);
    Check(encoded.Position == encoded.Length, "Witness bytes left unread");
    return root;
}

void Run(string name, Action test)
{
    try
    {
        test();
        Console.WriteLine($"PASS {name}");
    }
    catch (Exception error)
    {
        failures++;
        Console.Error.WriteLine($"FAIL {name}: {error.Message}");
    }
}

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

static void Reject<TException>(Action test) where TException : Exception
{
    try { test(); }
    catch (TException) { return; }
    throw new InvalidOperationException($"Expected {typeof(TException).Name}");
}
