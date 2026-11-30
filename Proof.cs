using System.Security.Cryptography;

internal sealed class Proof : IDisposable
{
    public readonly string DirectoryPath;
    private readonly FileStream output;
    private readonly FileStream salts;
    private readonly string sessionId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private readonly byte[] buffer = new byte[Merkle.BlockSize];
    private int used;
    private int checkpoints;
    private readonly object gate = new();
    private readonly IncrementalHash roots = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private readonly PeriodicTimer timer;
    private readonly Task worker;
    private readonly Action<string>? timestamped;
    private readonly Action? checkpointFailed;
    private long signedLength;
    private long length;
    private string previous = new('0', 128);
    private volatile Exception? failure;

    public Proof(string directory, Action<string>? timestamped = null, Action? checkpointFailed = null)
    {
        this.timestamped = timestamped;
        this.checkpointFailed = checkpointFailed;
        string? setting = Environment.GetEnvironmentVariable("LYRA_CHECKPOINT_SECONDS");
        int seconds = 15;
        if (setting != null && (!int.TryParse(setting, out seconds) || seconds is < 1 or > 60))
            throw new ArgumentException(Messages.CheckpointInterval);
        DirectoryPath = Evidence.PublicDirectory(directory);
        output = Session.NewFile(Evidence.PrivateDirectory(directory), Evidence.Output);
        salts = Session.NewFile(Evidence.PrivateDirectory(directory), Evidence.Salts);
        timer = new PeriodicTimer(TimeSpan.FromSeconds(seconds));
        worker = RunTimer();
    }

    private async Task RunTimer()
    {
        try
        {
            while (await timer.WaitForNextTickAsync()) Checkpoint();
        }
        catch (Exception e)
        {
            failure = e;
            checkpointFailed?.Invoke();
            Console.Error.WriteLine(Messages.CheckpointFailed(e.Message));
        }
    }

    public static string Block(int number) => $"block-{number:D8}";
    public static string Statement(string id, int number, long total, string previous, byte[] root) =>
        FormattableString.Invariant($"{Evidence.IntervalStatement}\n{id}\n{number}\n{total}\n{previous}\n{Convert.ToHexString(root)}\n");

    public void Append(ReadOnlySpan<byte> bytes)
    {
        lock (gate)
        {
            output.Write(bytes);
            if (failure != null) return;
            length += bytes.Length;
            while (!bytes.IsEmpty)
            {
                int take = Math.Min(buffer.Length - used, bytes.Length);
                bytes[..take].CopyTo(buffer.AsSpan(used));
                used += take;
                bytes = bytes[take..];
                if (used == buffer.Length) AddBlock();
            }
        }
    }

    private void AddBlock()
    {
        byte[] seed = RandomNumberGenerator.GetBytes(Merkle.SaltSize);
        salts.Write(seed);
        roots.AppendData(SeedWitness.Root(buffer.AsSpan(0, used), seed));
        used = 0;
    }

    private void Checkpoint()
    {
        long end;
        byte[] digest;
        lock (gate)
        {
            if (length == signedLength) return;
            if (used > 0) AddBlock();
            salts.Flush(true);
            output.Flush(true);
            digest = roots.GetHashAndReset();
            end = length;
        }
        // The timer has one consumer. Capture continues while the authority signs.
        string name = Block(++checkpoints);
        string blocks = Evidence.BlockDirectory(DirectoryPath);
        Session.Write(blocks, name, Statement(sessionId, checkpoints, end, previous, digest));
        string path = Path.Combine(blocks, name);
        Timestamp.Sign(path);
        if (timestamped != null) timestamped(Timestamp.ReceiptTime(path));
        previous = Merkle.HashFile(path + Evidence.ReceiptExtension);
        signedLength = end;
    }

    public void Finish(string directory, string? archiveFile)
    {
        StopTimer();
        if (failure != null) throw new IOException(Messages.ProofIncomplete, failure);
        Checkpoint();
        output.Dispose();
        salts.Dispose();
        string privateDirectory = Evidence.PrivateDirectory(directory);
        Session.Seal(privateDirectory);
        Timestamp.Sign(Path.Combine(privateDirectory, Evidence.PrivateManifest));
        Timestamp.SaveCertificates(Path.Combine(privateDirectory, Evidence.PrivateManifest + Evidence.ReceiptExtension),
            Path.Combine(privateDirectory, Evidence.TsaCertificates));
        using (var salt = Session.NewFile(Evidence.PrivateDirectory(directory), Evidence.ArchiveSalt))
            salt.Write(RandomNumberGenerator.GetBytes(Merkle.SaltSize));
        Playback.WriteTools(DirectoryPath);
        string readme = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Readme));
        string verifier = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Verifier));
        string timing = Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Timing));
        string ciphertext = archiveFile == null ? "-" : Merkle.HashFile(archiveFile);
        Session.Write(DirectoryPath, Evidence.Index, FormattableString.Invariant(
            $"{Evidence.IndexVersion}\n{sessionId}\n{checkpoints}\n{length}\n{previous}\n{Convert.ToHexString(Merkle.PrivateDigest(directory))}\n{timing}\n{ciphertext}\n{readme}\n{verifier}\n"));
        Session.Write(DirectoryPath, Evidence.FinalManifest, $"{Merkle.HashFile(Path.Combine(DirectoryPath, Evidence.Index))}  {Evidence.Index}\n");
        Timestamp.Sign(Path.Combine(DirectoryPath, Evidence.FinalManifest));
    }

    private void StopTimer()
    {
        timer.Dispose();
        worker.GetAwaiter().GetResult();
    }

    public void Dispose()
    {
        StopTimer();
        roots.Dispose();
        output.Dispose();
        salts.Dispose();
    }
}
