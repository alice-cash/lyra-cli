using System.Security.Cryptography;

internal static class SeedWitness
{
    private const byte Hidden = 0;
    private const byte Visible = 1;
    private const byte Split = 2;

    private static byte[] Child(byte[] seed, byte side) =>
        HMACSHA256.HashData(seed.AsSpan(), [side]);

    public static byte[] Root(ReadOnlySpan<byte> data, byte[] seed)
    {
        if (data.Length == 1) return Merkle.Leaf(data[0], seed);
        int split = Merkle.Split(data.Length);
        return Merkle.Pair(Root(data[..split], Child(seed, 0)), Root(data[split..], Child(seed, 1)));
    }

    public static void Write(Stream witness, ReadOnlySpan<byte> original, ReadOnlySpan<bool> hidden, byte[] seed)
    {
        bool first = hidden[0];
        if (hidden.IndexOf(!first) < 0)
        {
            witness.WriteByte(first ? Hidden : Visible);
            witness.Write(first ? Root(original, seed) : seed);
            return;
        }

        witness.WriteByte(Split);
        int split = Merkle.Split(original.Length);
        Write(witness, original[..split], hidden[..split], Child(seed, 0));
        Write(witness, original[split..], hidden[split..], Child(seed, 1));
    }

    public static byte[] Read(Stream output, Stream witness, int count, bool disclosure)
    {
        byte[] data = new byte[count];
        long start = output.Position;
        output.ReadExactly(data);
        return disclosure ? ReadNode(witness, data, start) : Root(data, ReadValue(witness));
    }

    private static byte[] ReadValue(Stream witness)
    {
        byte[] value = new byte[Merkle.SaltSize];
        witness.ReadExactly(value);
        return value;
    }

    private static byte[] ReadNode(Stream witness, ReadOnlySpan<byte> data, long start)
    {
        switch (witness.ReadByte())
        {
            case Visible:
                return Root(data, ReadValue(witness));
            case Hidden:
                int mismatch = data.IndexOfAnyExcept((byte)'*');
                if (mismatch >= 0) throw new InvalidDataException(Messages.BadDisclosureAt(start + mismatch));
                return ReadValue(witness);
            case Split when data.Length > 1:
                int split = Merkle.Split(data.Length);
                return Merkle.Pair(ReadNode(witness, data[..split], start),
                    ReadNode(witness, data[split..], start + split));
            default:
                throw new InvalidDataException(Messages.BadDisclosureAt(start));
        }
    }
}
