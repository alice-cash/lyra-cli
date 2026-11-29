using System.Security.Cryptography;
using System.Globalization;
using System.Text;

internal static class Disclosure
{
    private sealed record Range(long Start, long End, string Reason);

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }

    private static void CheckText(string directory, string name, string expected)
    {
        Require(File.ReadAllBytes(Path.Combine(directory, name)).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(expected)),
            Messages.Integrity(name));
    }

    public static void Verify(string directory, bool disclosure, Action<string, string>? report = null)
    {
        if (disclosure && Directory.Exists(Path.Combine(directory, Evidence.Public)))
            directory = Path.Combine(directory, Evidence.Public);
        directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        bool flatExport = disclosure && File.Exists(Path.Combine(directory, Evidence.Index));
        string proof = flatExport ? directory : Evidence.PublicDirectory(directory);
        string data = disclosure ? directory : Evidence.PrivateDirectory(directory);
        void VerifyReceipt(string path)
        {
            Timestamp.Verify(path);
            report?.Invoke(Path.GetFileName(path), Timestamp.ReceiptTime(path));
        }

        var failures = new List<string>();
        VerifyReceipt(Path.Combine(proof, Evidence.FinalManifest));
        CheckText(proof, Evidence.FinalManifest, $"{Merkle.HashFile(Path.Combine(proof, Evidence.Index))}  {Evidence.Index}\n");
        string[] index = File.ReadAllLines(Path.Combine(proof, Evidence.Index));
        bool compact = index.Length == 10 && index[0] == Evidence.CompactIndexVersion;
        bool interval = compact || (index.Length == 10 && index[0] == Evidence.IntervalIndexVersion);
        bool timed = interval || (index.Length == 10 && index[0] == Evidence.IndexVersion);
        Require((timed || (index.Length == 6 && index[0] == Evidence.LegacyIndexVersion)) && Convert.FromHexString(index[1]).Length == 32,
            Messages.BadIndex);
        if (timed) Require(Merkle.HashFile(Path.Combine(proof, Evidence.Timing)) == index[6], Messages.BadTiming);
        if (timed)
        {
            string tools = flatExport ? Path.Combine(directory, Evidence.SignedTools) : disclosure ? directory : proof;
            CheckTool(tools, Evidence.Readme, index[8]);
            CheckTool(tools, Evidence.Verifier, index[9]);
        }
        long length = long.Parse(index[3], CultureInfo.InvariantCulture);
        using var output = File.OpenRead(Path.Combine(data, Evidence.Output));
        Require(output.Length == length, Messages.WrongLength);
        int blocks = int.Parse(index[2], CultureInfo.InvariantCulture);
        Require(interval ? blocks >= 0 && blocks <= length : blocks == length / Merkle.BlockSize + (length % Merkle.BlockSize == 0 ? 0 : 1), Messages.WrongCount);
        using var witness = File.OpenRead(Path.Combine(data, disclosure ? Evidence.Witness : Evidence.Salts));
        string previous = new('0', 128);
        byte[] salt = new byte[Merkle.SaltSize];
        for (int n = 1; n <= blocks; n++)
        {
            string name = Proof.Block(n);
            string blockDirectory = flatExport ? Path.Combine(proof, Evidence.Blocks) : Evidence.BlockDirectory(proof);
            string path = Path.Combine(blockDirectory, name);
            long start = output.Position;
            long witnessStart = witness.Position;
            long end = start + Math.Min(Merkle.BlockSize, length - start);
            if (interval)
            {
                string[] fields = File.ReadAllLines(path);
                Require(fields.Length == 6 && long.TryParse(fields[3], CultureInfo.InvariantCulture, out end)
                    && end > output.Position && end <= length, Messages.BadEnding);
            }
            using var roots = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] digest = [];
            while (output.Position < end)
            {
                int count = (int)Math.Min(Merkle.BlockSize, end - output.Position);
                digest = compact ? SeedWitness.Read(output, witness, count, disclosure)
                    : ReadBlock(output, witness, disclosure, salt, count);
                if (interval) roots.AppendData(digest);
            }
            if (interval) digest = roots.GetHashAndReset();
            string expected = Proof.Statement(index[1], n, end, previous, digest, interval);
            VerifyReceipt(path);
            byte[] statement = File.ReadAllBytes(path);
            if (!statement.AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(expected)))
            {
                string message = Messages.CheckpointRange(name, start, end);
                string actual = Encoding.UTF8.GetString(statement);
                string[] lines = actual.Split('\n');
                if (disclosure && end - start <= 65536 && lines.Length == 7 &&
                    actual == expected[..^65] + lines[5] + "\n" &&
                    Terminal.FindProgram("python3") != null &&
                    Playback.LocateBitFlip(data, start, end, lines[5], interval, compact ? witnessStart : null) is { } flip)
                    message = Messages.ChangedByte(name, flip.Offset);
                failures.Add(message);
            }
            previous = Merkle.HashFile(path + Evidence.ReceiptExtension);
        }
        Require(output.Position == length && previous == index[4] && witness.ReadByte() == -1, Messages.BadEnding);
        if (disclosure)
        {
            string redaction = Path.Combine(directory, Evidence.RedactionManifest);
            if (File.Exists(redaction) || File.Exists(redaction + Evidence.ReceiptExtension) ||
                File.Exists(Path.Combine(directory, Evidence.RedactionReason)))
            {
                VerifyReceipt(redaction);
                string[] expected = File.ReadAllLines(redaction);
                string[] actual = RedactionManifest(directory).Split('\n', StringSplitOptions.RemoveEmptyEntries);
                if (!expected.SequenceEqual(actual))
                {
                    foreach (string entry in expected.Except(actual, StringComparer.Ordinal))
                        failures.Add(Messages.Integrity(entry.Length > 130 ? entry[130..] : Evidence.RedactionManifest));
                    if (!expected.Except(actual, StringComparer.Ordinal).Any())
                        failures.Add(Messages.Integrity(Evidence.RedactionManifest));
                }
            }
            try
            {
                if (timed || File.Exists(Path.Combine(directory, Evidence.Cast))) Playback.Cast(directory, false);
            }
            catch (InvalidDataException error) { failures.Add(error.Message); }
            if (failures.Count > 0) throw new InvalidDataException(string.Join(Environment.NewLine, failures));
            return;
        }

        Require(Convert.ToHexString(Merkle.PrivateDigest(directory)) == index[5], Messages.BadCommitment);
        VerifyReceipt(Path.Combine(data, Evidence.ManifestName(directory)));
        var manifest = new StringBuilder();
        foreach (string name in Session.ArchiveFiles)
            manifest.Append($"{Merkle.HashFile(Path.Combine(data, name))}  {name}\n");
        CheckText(data, Evidence.ManifestName(directory), manifest.ToString());
        if (failures.Count > 0) throw new InvalidDataException(string.Join(Environment.NewLine, failures));
    }

    private static void CheckTool(string directory, string name, string digest)
    {
        string path = Path.Combine(directory, name);
        Require(File.Exists(path) && Merkle.HashFile(path) == digest, Messages.ChangedTool(path));
    }

    private static byte[] ReadBlock(Stream output, Stream witness, bool disclosure, byte[] salt, int count)
    {
        var leaves = new byte[count][];
        for (int i = 0; i < count; i++)
        {
            int value = output.ReadByte();
            int tag = disclosure ? witness.ReadByte() : 1;
            witness.ReadExactly(salt);
            if (value < 0 || !(tag == 1 || (tag == 0 && value == '*')))
                throw new InvalidDataException(Messages.BadDisclosureAt(output.Position - 1));
            leaves[i] = tag == 1 ? Merkle.Leaf((byte)value, salt) : salt.ToArray();
        }
        return Merkle.Root(leaves, 0, count);
    }

    private static string RedactionManifest(string directory)
    {
        var entries = new StringBuilder();
        var files = Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(directory, path))
            .Where(name => name != Evidence.RedactionManifest && name != Evidence.RedactionManifest + Evidence.ReceiptExtension)
            .Order(StringComparer.Ordinal);
        foreach (string name in files)
        {
            if (name.Contains('\n') || name.Contains('\r') || name.Contains('\\'))
                throw new InvalidDataException(Messages.BadDisclosure);
            entries.Append($"{Merkle.HashFile(Path.Combine(directory, name))}  {name}\n");
        }
        return entries.ToString();
    }

    private static void WriteCompactExport(Stream original, Stream seeds, Stream visible, Stream witness,
        string proof, string[] index, List<Range> ranges)
    {
        int checkpoints = int.Parse(index[2], CultureInfo.InvariantCulture);
        string blocks = Evidence.BlockDirectory(proof);
        int range = 0;
        byte[] seed = new byte[Merkle.SaltSize];
        for (int number = 1; number <= checkpoints; number++)
        {
            string[] statement = File.ReadAllLines(Path.Combine(blocks, Proof.Block(number)));
            long end = long.Parse(statement[3], CultureInfo.InvariantCulture);
            while (original.Position < end)
            {
                long start = original.Position;
                int count = (int)Math.Min(Merkle.BlockSize, end - start);
                byte[] bytes = new byte[count];
                original.ReadExactly(bytes);
                seeds.ReadExactly(seed);
                bool[] hidden = new bool[count];
                for (int i = 0; i < count; i++)
                {
                    long at = start + i;
                    while (range < ranges.Count && at >= ranges[range].End) range++;
                    hidden[i] = range < ranges.Count && at >= ranges[range].Start;
                }
                SeedWitness.Write(witness, bytes, hidden, seed);
                for (int i = 0; i < count; i++)
                    if (hidden[i]) bytes[i] = (byte)'*';
                visible.Write(bytes);
            }
        }
    }

    public static void Export(string directory, string destination, string[] specs, string? reason = null)
    {
        if (specs.Length == 0) throw new ArgumentException(Messages.ExpectedExport);
        Timestamp.CheckConfiguration();
        Verify(directory, false);
        string data = Evidence.PrivateDirectory(directory);
        string proof = Evidence.PublicDirectory(directory);
        using var original = File.OpenRead(Path.Combine(data, Evidence.Output));
        using var salts = File.OpenRead(Path.Combine(data, Evidence.Salts));
        var selections = new List<Range>();
        foreach (string spec in specs)
        {
            int first = spec.IndexOf(':');
            int second = spec.IndexOf(':', first + 1);
            string range = spec;
            if (second >= 0)
            {
                range = spec[..second];
                reason = spec[(second + 1)..];
            }
            if (string.IsNullOrWhiteSpace(reason)) throw new ArgumentException(Messages.ExpectedExport);
            var (start, size) = Transcript.ParseRange(range, original.Length);
            selections.Add(new(start, start + size, reason));
        }
        var ranges = selections.OrderBy(range => range.Start).ToList();
        destination = Path.GetFullPath(destination);
        string parent = Path.GetDirectoryName(destination) ?? throw new ArgumentException(Messages.ChooseExport);
        if (Directory.Exists(destination) || File.Exists(destination)) throw new IOException(Messages.ExistingExport);
        string stage = Path.Combine(parent, ".lyra-export-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        string target = Path.Combine(stage, Evidence.Public);
        string targetBlocks = Path.Combine(target, Evidence.Blocks);
        try
        {
            Directory.CreateDirectory(targetBlocks);
            using (var visible = Session.NewFile(target, Evidence.Output))
            using (var witness = Session.NewFile(target, Evidence.Witness))
            {
                string[] sourceIndex = File.ReadAllLines(Path.Combine(proof, Evidence.Index));
                if (sourceIndex[0] == Evidence.CompactIndexVersion)
                    WriteCompactExport(original, salts, visible, witness, proof, sourceIndex, ranges);
                else
                {
                    byte[] salt = new byte[Merkle.SaltSize];
                    int range = 0;
                    for (long at = 0; at < original.Length; at++)
                    {
                        while (range < ranges.Count && at >= ranges[range].End) range++;
                        bool hide = range < ranges.Count && at >= ranges[range].Start;
                        byte value = checked((byte)original.ReadByte());
                        salts.ReadExactly(salt);
                        visible.WriteByte(hide ? (byte)'*' : value);
                        witness.WriteByte(hide ? (byte)0 : (byte)1);
                        witness.Write(hide ? Merkle.Leaf(value, salt) : salt);
                    }
                }
            }
            void Copy(string name) => File.Copy(Path.Combine(proof, name), Path.Combine(target, name));
            Copy(Evidence.Index);
            Copy(Evidence.FinalManifest);
            Copy(Evidence.FinalManifest + Evidence.ReceiptExtension);
            string[] index = File.ReadAllLines(Path.Combine(target, Evidence.Index));
            int checkpoints = int.Parse(index[2], CultureInfo.InvariantCulture);
            for (int n = 1; n <= checkpoints; n++)
            {
                string name = Proof.Block(n);
                string blocks = Evidence.BlockDirectory(proof);
                File.Copy(Path.Combine(blocks, name), Path.Combine(targetBlocks, name));
                string receipt = name + Evidence.ReceiptExtension;
                File.Copy(Path.Combine(blocks, receipt), Path.Combine(targetBlocks, receipt));
            }
            if (index[0] is Evidence.IndexVersion or Evidence.IntervalIndexVersion or Evidence.CompactIndexVersion)
            {
                Copy(Evidence.Timing);
                string signedTools = Path.Combine(target, Evidence.SignedTools);
                Directory.CreateDirectory(signedTools);
                foreach (string name in new[] { Evidence.Readme, Evidence.Verifier })
                    File.Copy(Path.Combine(proof, name), Path.Combine(signedTools, name));
            }
            Playback.WriteTools(target);
            Playback.Cast(target, create: true);
            Timestamp.CopyTrust(target);
            Timestamp.SaveCertificates(Path.Combine(target, Evidence.FinalManifest + Evidence.ReceiptExtension),
                Path.Combine(target, Evidence.TsaCertificates));
            var redactions = selections.Select(range => new { offset = range.Start, length = range.End - range.Start, reason = range.Reason });
            Session.Write(target, Evidence.RedactionReason,
                System.Text.Json.JsonSerializer.Serialize(new { redactions, redactedAtUtc = DateTime.UtcNow }) + "\n");
            Session.Write(target, Evidence.RedactionManifest, RedactionManifest(target));
            Timestamp.Sign(Path.Combine(target, Evidence.RedactionManifest));
            Verify(stage, true);
            Directory.Move(stage, destination);
        }
        finally
        {
            if (Directory.Exists(stage)) Directory.Delete(stage, recursive: true);
        }
    }
}
