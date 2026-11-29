using System.Globalization;
using System.Text;

internal static class Disclosure
{
    private sealed record Range(long Start, long End);

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }

    private static void CheckText(string directory, string name, string expected)
    {
        Require(File.ReadAllBytes(Path.Combine(directory, name)).AsSpan().SequenceEqual(Encoding.UTF8.GetBytes(expected)),
            Messages.Integrity(name));
    }

    public static void Verify(string directory, bool disclosure)
    {
        string proof = Path.Combine(directory, Evidence.Proof);
        Timestamp.Verify(Path.Combine(proof, Evidence.FinalManifest));
        CheckText(proof, Evidence.FinalManifest, $"{Merkle.HashFile(Path.Combine(proof, Evidence.Index))}  {Evidence.Index}\n");
        string[] index = File.ReadAllLines(Path.Combine(proof, Evidence.Index));
        bool timed = index.Length == 10 && index[0] == Evidence.IndexVersion;
        Require((timed || (index.Length == 6 && index[0] == Evidence.LegacyIndexVersion)) && Convert.FromHexString(index[1]).Length == 32,
            Messages.BadIndex);
        if (timed) Require(Merkle.HashFile(Path.Combine(proof, Evidence.Timing)) == index[6], Messages.BadTiming);
        if (timed)
        {
            string tools = disclosure ? directory : proof;
            Require(Merkle.HashFile(Path.Combine(tools, Evidence.Readme)) == index[8] &&
                Merkle.HashFile(Path.Combine(tools, Evidence.Verifier)) == index[9], Messages.ChangedTools);
        }
        long length = long.Parse(index[3], CultureInfo.InvariantCulture);
        using var output = File.OpenRead(Path.Combine(directory, Evidence.Output));
        Require(output.Length == length, Messages.WrongLength);
        int blocks = int.Parse(index[2], CultureInfo.InvariantCulture);
        Require(blocks == length / Merkle.BlockSize + (length % Merkle.BlockSize == 0 ? 0 : 1), Messages.WrongCount);
        using var witness = File.OpenRead(Path.Combine(directory, disclosure ? Evidence.Witness : Evidence.Salts));
        string previous = new('0', 128);
        byte[] salt = new byte[Merkle.SaltSize];
        for (int n = 1; n <= blocks; n++)
        {
            int count = (int)Math.Min(Merkle.BlockSize, length - output.Position);
            var leaves = new byte[count][];
            for (int i = 0; i < count; i++)
            {
                int value = output.ReadByte();
                int tag = disclosure ? witness.ReadByte() : 1;
                witness.ReadExactly(salt);
                if (value < 0 || !(tag == 1 || (tag == 0 && value == '*')))
                    throw new InvalidDataException(Messages.BadDisclosure);
                leaves[i] = tag == 1 ? Merkle.Leaf((byte)value, salt) : salt.ToArray();
            }
            string name = Proof.Block(n);
            CheckText(proof, name, Proof.Statement(index[1], n, output.Position, previous, Merkle.Root(leaves, 0, count)));
            string path = Path.Combine(proof, name);
            Timestamp.Verify(path);
            previous = Merkle.HashFile(path + Evidence.ReceiptExtension);
        }
        Require(previous == index[4] && witness.ReadByte() == -1, Messages.BadEnding);
        if (disclosure)
        {
            if (timed || File.Exists(Path.Combine(directory, Evidence.Cast))) Playback.Cast(directory, false);
            return;
        }

        Require(Convert.ToHexString(Merkle.PrivateDigest(directory)) == index[5], Messages.BadCommitment);
        Timestamp.Verify(Path.Combine(directory, Evidence.PrivateManifest));
        var manifest = new StringBuilder();
        foreach (string name in Session.ArchiveFiles)
            manifest.Append($"{Merkle.HashFile(Path.Combine(directory, name))}  {name}\n");
        CheckText(directory, Evidence.PrivateManifest, manifest.ToString());
    }

    public static void Export(string directory, string destination, string[] specs)
    {
        Verify(directory, false);
        using var original = File.OpenRead(Path.Combine(directory, Evidence.Output));
        using var salts = File.OpenRead(Path.Combine(directory, Evidence.Salts));
        var ranges = new List<Range>();
        foreach (string spec in specs)
        {
            var parts = spec.Split(':');
            if (parts.Length != 2 || !long.TryParse(parts[0], out long start) || !long.TryParse(parts[1], out long size)
                || start < 0 || size <= 0 || start > original.Length - size)
                throw new ArgumentException(Messages.Range(spec));
            ranges.Add(new(start, start + size));
        }
        ranges.Sort((a, b) => a.Start.CompareTo(b.Start));
        destination = Path.GetFullPath(destination);
        string parent = Path.GetDirectoryName(destination) ?? throw new ArgumentException(Messages.ChooseExport);
        if (Directory.Exists(destination) || File.Exists(destination)) throw new IOException(Messages.ExistingExport);
        string stage = Path.Combine(parent, ".lyra-export-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            using (var visible = Session.NewFile(stage, Evidence.Output))
            using (var witness = Session.NewFile(stage, Evidence.Witness))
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
            string target = Path.Combine(stage, Evidence.Proof);
            Directory.CreateDirectory(target);
            void Copy(string name) => File.Copy(Path.Combine(directory, Evidence.Proof, name), Path.Combine(target, name));
            Copy(Evidence.Index);
            Copy(Evidence.FinalManifest);
            Copy(Evidence.FinalManifest + Evidence.ReceiptExtension);
            for (long at = 0; at < original.Length; at += Merkle.BlockSize)
            {
                string name = Proof.Block(checked((int)(at / Merkle.BlockSize + 1)));
                Copy(name);
                Copy(name + Evidence.ReceiptExtension);
            }
            if (File.ReadLines(Path.Combine(target, Evidence.Index)).First() == Evidence.IndexVersion)
            {
                Copy(Evidence.Timing);
                foreach (string name in new[] { Evidence.Readme, Evidence.Verifier })
                    File.Copy(Path.Combine(directory, Evidence.Proof, name), Path.Combine(stage, name));
            }
            else Playback.WriteTools(stage);
            Playback.Cast(stage, create: true);
            Verify(stage, true);
            Directory.Move(stage, destination);
        }
        finally
        {
            if (Directory.Exists(stage)) Directory.Delete(stage, recursive: true);
        }
    }
}
