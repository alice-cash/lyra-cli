using System.Diagnostics;
using System.Text;
using System.Text.Json;

internal sealed class Recorder : IDisposable
{
    private readonly FileStream file;
    private readonly StreamWriter? timing;
    private readonly EncryptedArchive? archive;
    private readonly Proof? proof;
    private readonly Stopwatch clock = Stopwatch.StartNew();
    private readonly Decoder decoder = Encoding.UTF8.GetDecoder();
    private readonly char[] chars = new char[4098];
    private IOException? error;

    public Recorder(string directory, (int Width, int Height) size, Proof? proof, EncryptedArchive? archive)
    {
        this.archive = archive;
        this.proof = proof;
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (proof != null)
        {
            timing = new StreamWriter(Session.NewFile(proof.DirectoryPath, Evidence.Timing));
            timing.WriteLine(FormattableString.Invariant($"{timestamp} {size.Width} {size.Height}"));
        }
        file = Session.NewFile(directory, Evidence.Cast);
        WriteLine(new { version = 2, width = size.Width, height = size.Height, timestamp });
    }

    private void WriteLine(object value)
    {
        file.Write(JsonSerializer.SerializeToUtf8Bytes(value));
        file.WriteByte((byte)'\n');
        file.Flush();
    }

    private void Event(string type, string data)
    {
        lock (file)
        {
            if (error != null) return;
            try { WriteLine(new object[] { clock.ElapsedMilliseconds / 1000m, type, data }); }
            catch (IOException e) { error = e; }
        }
    }

    public void Output(ReadOnlySpan<byte> bytes, bool flush = false)
    {
        if (!bytes.IsEmpty)
        {
            archive?.Write(bytes);
            lock (file) timing?.WriteLine(FormattableString.Invariant($"{clock.ElapsedMilliseconds} o {bytes.Length}"));
            proof?.Append(bytes);
        }
        int count = decoder.GetChars(bytes, chars, flush);
        if (count > 0) Event("o", new string(chars, 0, count));
    }

    public void Resize(int width, int height)
    {
        lock (file)
        {
            timing?.WriteLine(FormattableString.Invariant($"{clock.ElapsedMilliseconds} r {width} {height}"));
            Event("r", $"{width}x{height}");
        }
    }

    public void Finish()
    {
        timing?.Dispose();
        Output([], true);
        file.Flush(true);
        file.Dispose();
        if (error != null) throw error;
    }

    public void Dispose() { timing?.Dispose(); file.Dispose(); }
}
