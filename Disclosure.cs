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
        Require(index.Length == 10 && index[0] == Evidence.IndexVersion && Convert.FromHexString(index[1]).Length == 32,
            Messages.BadIndex);
        Require(Merkle.HashFile(Path.Combine(proof, Evidence.Timing)) == index[6], Messages.BadTiming);
        string tools = flatExport ? Path.Combine(directory, Evidence.SignedTools) : disclosure ? directory : proof;
        CheckTool(tools, Evidence.Readme, index[8]);
        CheckTool(tools, Evidence.Verifier, index[9]);
        long length = long.Parse(index[3], CultureInfo.InvariantCulture);
        using var output = File.OpenRead(Path.Combine(data, Evidence.Output));
        Require(output.Length == length, Messages.WrongLength);
        int blocks = int.Parse(index[2], CultureInfo.InvariantCulture);
        Require(blocks >= 0 && blocks <= length, Messages.WrongCount);
        using var witness = File.OpenRead(Path.Combine(data, disclosure ? Evidence.Witness : Evidence.Salts));
        string previous = new('0', 128);
        for (int n = 1; n <= blocks; n++)
        {
            string name = Proof.Block(n);
            string blockDirectory = flatExport ? Path.Combine(proof, Evidence.Blocks) : Evidence.BlockDirectory(proof);
            string path = Path.Combine(blockDirectory, name);
            long start = output.Position;
            long witnessStart = witness.Position;
            string[] fields = File.ReadAllLines(path);
            Require(fields.Length == 6, Messages.BadEnding);
            Require(long.TryParse(fields[3], CultureInfo.InvariantCulture, out long end)
                && end > start && end <= length, Messages.BadEnding);
            using var roots = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            while (output.Position < end)
            {
                int count = (int)Math.Min(Merkle.BlockSize, end - output.Position);
                roots.AppendData(SeedWitness.Read(output, witness, count, disclosure));
            }
            string expected = Proof.Statement(index[1], n, end, previous, roots.GetHashAndReset());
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
                    Playback.LocateBitFlip(data, start, end, lines[5], witnessStart) is { } flip)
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
                Playback.Cast(directory, false);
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
            string[] index = File.ReadAllLines(Path.Combine(proof, Evidence.Index));
            using (var visible = Session.NewFile(target, Evidence.Output))
            using (var witness = Session.NewFile(target, Evidence.Witness))
            {
                WriteCompactExport(original, salts, visible, witness, proof, index, ranges);
            }
            void Copy(string name) => File.Copy(Path.Combine(proof, name), Path.Combine(target, name));
            Copy(Evidence.Index);
            Copy(Evidence.FinalManifest);
            Copy(Evidence.FinalManifest + Evidence.ReceiptExtension);
            int checkpoints = int.Parse(index[2], CultureInfo.InvariantCulture);
            for (int n = 1; n <= checkpoints; n++)
            {
                string name = Proof.Block(n);
                string blocks = Evidence.BlockDirectory(proof);
                File.Copy(Path.Combine(blocks, name), Path.Combine(targetBlocks, name));
                string receipt = name + Evidence.ReceiptExtension;
                File.Copy(Path.Combine(blocks, receipt), Path.Combine(targetBlocks, receipt));
            }
            Copy(Evidence.Timing);
            string signedTools = Path.Combine(target, Evidence.SignedTools);
            Directory.CreateDirectory(signedTools);
            foreach (string name in new[] { Evidence.Readme, Evidence.Verifier })
                File.Copy(Path.Combine(proof, name), Path.Combine(signedTools, name));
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
