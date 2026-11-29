using System.Globalization;
using System.Text;

internal static class Transcript
{
    public static (long Offset, long Length) ParseRange(string spec, long fileLength)
    {
        string[] parts = spec.Split(':');
        if (parts.Length != 2 || !long.TryParse(parts[0], CultureInfo.InvariantCulture, out long offset)
            || !long.TryParse(parts[1], CultureInfo.InvariantCulture, out long length)
            || offset < 0 || length <= 0 || offset > fileLength - length)
            throw new ArgumentException(Messages.Range(spec));
        return (offset, length);
    }

    public static void Print(string session, string? range, bool raw)
    {
        using var input = File.OpenRead(Path.Combine(Evidence.PrivateDirectory(session), Evidence.Output));
        var (offset, length) = range == null ? (0L, input.Length) : ParseRange(range, input.Length);
        input.Position = offset;
        if (raw)
        {
            using var output = Console.OpenStandardOutput();
            byte[] buffer = new byte[65536];
            while (length > 0)
            {
                int count = (int)Math.Min(length, buffer.Length);
                input.ReadExactly(buffer.AsSpan(0, count));
                output.Write(buffer, 0, count);
                length -= count;
            }
            return;
        }

        const int width = 16;
        Span<byte> row = stackalloc byte[width];
        var line = new StringBuilder(80);
        while (length > 0)
        {
            int count = (int)Math.Min(length, width);
            input.ReadExactly(row[..count]);
            line.Clear().Append(offset.ToString("D8", CultureInfo.InvariantCulture)).Append("  ");
            for (int i = 0; i < width; i++)
            {
                if (i == width / 2) line.Append(' ');
                if (i >= count) line.Append("  ");
                else if (row[i] is >= 0x21 and <= 0x7e) line.Append(' ').Append((char)row[i]);
                else line.Append(row[i].ToString("X2", CultureInfo.InvariantCulture));
                line.Append(' ');
            }
            line.Append(" |");
            foreach (byte value in row[..count])
                line.Append(value is >= 0x20 and <= 0x7e ? (char)value : '.');
            Console.WriteLine(line.Append('|').ToString());
            offset += count;
            length -= count;
        }
    }
}
