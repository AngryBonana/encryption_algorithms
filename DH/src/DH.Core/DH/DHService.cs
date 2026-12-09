using System.Numerics;
using System.Security.Cryptography;
using DH.Core.Math;


namespace DH.Core.DH;

public sealed class DiffieHellman : IDisposable
{
    public static readonly BigInteger DefaultP = new BigInteger(
    Convert.FromHexString(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
        "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
        "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
        "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
        "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
        "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"),
    isUnsigned: true,
    isBigEndian: true);

    private const int PrivateExponentBits = 256;

    private readonly BigInteger _p;
    private readonly BigInteger _g;
    private readonly int _byteLength;
    private readonly byte[] _privateExponent;

    public DiffieHellman(BigInteger? p = null, BigInteger? g = null)
    {
        _p = p ?? DefaultP;
        _g = g ?? 2;

        if (_p < 5) throw new ArgumentException("p must be >= 5", nameof(p));
        if (_g < 2 || _g >= _p - 1) throw new ArgumentException("g must be in [2, p-2]", nameof(g));

        _byteLength = (int)((_p.GetBitLength() + 7) / 8);
        _privateExponent = GeneratePrivateExponent(_p - 3);
    }

    public byte[] GeneratePublicValue()
    {
        var a = new BigInteger(_privateExponent, isUnsigned: true, isBigEndian: true);
        return ToFixedBigEndian(BigInteger.ModPow(_g, a, _p), _byteLength);
    }

    public byte[] ComputeSharedSecret(byte[] peerPublicBytes)
    {
        ArgumentNullException.ThrowIfNull(peerPublicBytes);

        var B = new BigInteger(peerPublicBytes, isUnsigned: true, isBigEndian: true);
        if (B <= BigInteger.One || B >= _p - 1)
            throw new CryptographicException("invalid peer public value");

        var a = new BigInteger(_privateExponent, isUnsigned: true, isBigEndian: true);
        var raw = ToFixedBigEndian(NumberTheory.ModPow(B, a, _p), _byteLength);

        var key = SHA256.HashData(raw);
        CryptographicOperations.ZeroMemory(raw);
        return key;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_privateExponent);

    private static byte[] ToFixedBigEndian(BigInteger v, int length)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > length) throw new InvalidOperationException("value too large");
        if (raw.Length == length) return raw;
        var result = new byte[length];
        Buffer.BlockCopy(raw, 0, result, length - raw.Length, raw.Length);
        return result;
    }

    private static byte[] GeneratePrivateExponent(BigInteger upperBound)
    {
        int bytes = System.Math.Max(PrivateExponentBits / 8, (int)((upperBound.GetBitLength() + 7) / 8));
        var buf = new byte[bytes];
        while (true)
        {
            RandomNumberGenerator.Fill(buf);
            var v = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
            v = 2 + (v % (upperBound - 1));
            var result = ToFixedBigEndian(v, bytes);
            CryptographicOperations.ZeroMemory(buf);
            return result;
        }
    }
}