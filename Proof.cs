using System.Security.Cryptography;

internal sealed class Proof : IDisposable
{
    public readonly string DirectoryPath;
    private readonly FileStream output;
    private readonly FileStream salts;
    private readonly string sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private readonly byte[] buffer = new byte[Merkle.BlockSize];
    private int used;
    private int blocks;
    private long length;
    private string previous = new('0', 128);
    private Exception? failure;

    public Proof(string directory)
    {
        DirectoryPath = Path.Combine(directory, Evidence.Proof);
        Directory.CreateDirectory(DirectoryPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        output = Session.NewFile(directory, Evidence.Output);
        salts = Session.NewFile(directory, Evidence.Salts);
    }

    public static string Block(int number) => $"block-{number:D8}";
    public static string Statement(string id, int number, long total, string previous, byte[] root) =>
        FormattableString.Invariant($"lyra-output-v1\n{id}\n{number}\n{total}\n{previous}\n{Convert.ToHexString(root)}\n");

    public void Append(ReadOnlySpan<byte> bytes)
    {
        output.Write(bytes);
        if (failure != null) return;
        while (!bytes.IsEmpty)
        {
            int take = Math.Min(buffer.Length - used, bytes.Length);
            bytes[..take].CopyTo(buffer.AsSpan(used));
            used += take;
            bytes = bytes[take..];
            if (used != buffer.Length) continue;
            try { Checkpoint(); }
            catch (Exception e) { failure = e; Console.Error.WriteLine(Messages.CheckpointFailed(e.Message)); return; }
        }
    }

    private void Checkpoint()
    {
        var random = RandomNumberGenerator.GetBytes(used * Merkle.SaltSize);
        salts.Write(random);
        salts.Flush(true);
        output.Flush(true);
        var leaves = new byte[used][];
        for (int i = 0; i < used; i++)
            leaves[i] = Merkle.Leaf(buffer[i], random.AsSpan(i * Merkle.SaltSize, Merkle.SaltSize));
        length += used;
        string name = Block(++blocks);
        Session.Write(DirectoryPath, name, Statement(sessionId, blocks, length, previous, Merkle.Root(leaves, 0, used)));
        string path = Path.Combine(DirectoryPath, name);
        Timestamp.Sign(path);
        previous = Merkle.HashFile(path + Evidence.ReceiptExtension);
        used = 0;
    }

    public void Finish(string directory, string? archiveFile)
    {
        if (failure != null) throw new IOException(Messages.ProofIncomplete, failure);
        if (used > 0) Checkpoint();
        output.Dispose();
        salts.Dispose();
        Session.Seal(directory, proof: true);
        Timestamp.Sign(Path.Combine(directory, Evidence.PrivateManifest));
        using (var salt = Session.NewFile(directory, Evidence.ArchiveSalt))
            salt.Write(RandomNumberGenerator.GetBytes(Merkle.SaltSize));
        Playback.WriteTools(DirectoryPath);
        string readme = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Readme));
        string verifier = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Verifier));
        string timing = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Timing));
        string ciphertext = archiveFile == null ? "-" : Merkle.HashFile(archiveFile);
        Session.Write(DirectoryPath, Evidence.Index, FormattableString.Invariant(
            $"{Evidence.IndexVersion}\n{sessionId}\n{blocks}\n{length}\n{previous}\n{Convert.ToHexString(Merkle.PrivateDigest(directory))}\n{timing}\n{ciphertext}\n{readme}\n{verifier}\n"));
        Session.Write(DirectoryPath, Evidence.FinalManifest, $"{Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Index))}  {Evidence.Index}\n");
        Timestamp.Sign(Path.Combine(DirectoryPath, Evidence.FinalManifest));
    }

    public void Dispose() { output.Dispose(); salts.Dispose(); }
}
