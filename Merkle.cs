using System.Security.Cryptography;

internal static class Merkle
{
    public const int BlockSize = 4096;
    public const int SaltSize = 32;

    public static byte[] Leaf(byte value, ReadOnlySpan<byte> salt)
    {
        Span<byte> data = stackalloc byte[34];
        data[0] = 0;
        data[1] = value;
        salt.CopyTo(data[2..]);
        return SHA256.HashData(data);
    }

    // Split at the largest power of two strictly below count. No duplicated leaves.
    public static byte[] Root(byte[][] leaves, int offset, int count)
    {
        if (count == 1) return leaves[offset];
        int split = Split(count);
        return Pair(Root(leaves, offset, split), Root(leaves, offset + split, count - split));
    }

    public static int Split(int count)
    {
        int split = 1;
        while (split * 2 < count) split *= 2;
        return split;
    }

    public static byte[] Pair(byte[] left, byte[] right) => SHA256.HashData([1, .. left, .. right]);

    public static string HashFile(string path)
    {
        using var file = File.OpenRead(path);
        return Convert.ToHexString(SHA512.HashData(file)).ToLowerInvariant();
    }

    public static byte[] PrivateDigest(string directory)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        byte[] salt = File.ReadAllBytes(Path.Combine(Evidence.PrivateDirectory(directory), Evidence.ArchiveSalt));
        if (salt.Length != SaltSize) throw new InvalidDataException(Messages.BadSalt);
        hash.AppendData(salt);
        hash.AppendData(File.ReadAllBytes(Path.Combine(Evidence.PrivateDirectory(directory), Evidence.ManifestName(directory))));
        return hash.GetHashAndReset();
    }
}
