using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SecureErase.Core;

/// <summary>
/// Produces the content of one overwrite pass. For <see cref="OverwritePattern.Random"/> the data is an AES-256-CTR
/// key stream under a per-pass secret key taken from the OS cryptographic RNG. The stream is seekable: the content of
/// any offset (multiple of 16) can be regenerated later, which is how read-back verification of a random pass works.
/// Not thread-safe.
/// </summary>
public sealed class PatternGenerator : IDisposable
{
    /// <summary>AES block size; offsets and lengths passed to <see cref="Fill"/> must be multiples of it for Random.</summary>
    public const int BlockSize = 16;

    private readonly Aes? _aes;
    private readonly byte _constant;

    public OverwritePattern Pattern { get; }

    private PatternGenerator(OverwritePattern pattern, byte[]? key)
    {
        Pattern = pattern;
        switch (pattern)
        {
            case OverwritePattern.Zeros:
                _constant = 0x00;
                break;
            case OverwritePattern.Ones:
                _constant = 0xFF;
                break;
            case OverwritePattern.Random:
                ArgumentNullException.ThrowIfNull(key);
                if (key.Length != 32) throw new ArgumentException("Key must be 32 bytes.", nameof(key));
                _aes = Aes.Create();
                _aes.Key = key;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(pattern));
        }
    }

    /// <summary>Creates a generator; a Random generator gets a fresh key from the cryptographic RNG.</summary>
    public static PatternGenerator Create(OverwritePattern pattern) =>
        new(pattern, pattern == OverwritePattern.Random ? RandomNumberGenerator.GetBytes(32) : null);

    /// <summary>Creates a Random generator with an explicit 32-byte key (tests).</summary>
    public static PatternGenerator CreateRandom(byte[] key) => new(OverwritePattern.Random, key);

    /// <summary>Fills <paramref name="destination"/> with the pass content for the disk byte range starting at
    /// <paramref name="offset"/>.</summary>
    public void Fill(long offset, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (_aes is null)
        {
            destination.Fill(_constant);
            return;
        }
        if (offset % BlockSize != 0 || destination.Length % BlockSize != 0)
            throw new ArgumentException("Offset and length must be multiples of 16 for the random pattern.");

        // Counter blocks: little-endian 64-bit block index followed by 8 zero bytes, then AES-ECB in place = CTR key stream.
        ulong block = (ulong)(offset / BlockSize);
        for (int i = 0; i < destination.Length; i += BlockSize)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(i, 8), block++);
            destination.Slice(i + 8, 8).Clear();
        }
        int written = _aes.EncryptEcb(destination, destination, PaddingMode.None);
        if (written != destination.Length) throw new CryptographicException("Unexpected AES output length.");
    }

    public void Dispose() => _aes?.Dispose();
}
