using System.Numerics;
using System.Security.Cryptography;
using Xunit;
using DH.Core.DH;

namespace DH.Tests;

public class DiffieHellmanTests
{
    [Fact]
    public void SharedSecret_Matches_BetweenAliceAndBob()
    {
        using var alice = new DiffieHellman();
        using var bob = new DiffieHellman();

        var a = alice.GeneratePublicValue();
        var b = bob.GeneratePublicValue();

        var kA = alice.ComputeSharedSecret(b);
        var kB = bob.ComputeSharedSecret(a);

        Assert.True(kA.AsSpan().SequenceEqual(kB));
    }

    [Fact]
    public void SharedSecret_Is32Bytes_Sha256()
    {
        using var alice = new DiffieHellman();
        using var bob = new DiffieHellman();

        var kA = alice.ComputeSharedSecret(bob.GeneratePublicValue());

        Assert.Equal(32, kA.Length); // SHA-256
    }

    [Fact]
    public void PublicValue_HasFixedLength_256Bytes()
    {
        using var dh = new DiffieHellman();
        var A = dh.GeneratePublicValue();
        Assert.Equal(256, A.Length); // 2048 / 8
    }

    [Fact]
    public void PublicValue_IsDeterministic_WithinSession()
    {
        using var dh = new DiffieHellman();
        var A1 = dh.GeneratePublicValue();
        var A2 = dh.GeneratePublicValue();
        Assert.True(A1.AsSpan().SequenceEqual(A2)); // a фиксировано внутри объекта
    }

    [Fact]
    public void DifferentSessions_ProduceDifferentPublicValues()
    {
        using var dh1 = new DiffieHellman();
        using var dh2 = new DiffieHellman();
        Assert.False(dh1.GeneratePublicValue().AsSpan()
                        .SequenceEqual(dh2.GeneratePublicValue()));
    }

    [Fact]
    public void ComputeSharedSecret_RejectsTooSmallB()
    {
        using var dh = new DiffieHellman();
        var one = new byte[256];
        one[^1] = 1;
        Assert.Throws<CryptographicException>(() => dh.ComputeSharedSecret(one));

        var zero = new byte[256];
        Assert.Throws<CryptographicException>(() => dh.ComputeSharedSecret(zero));
    }

    [Fact]
    public void ComputeSharedSecret_RejectsBEqualToPminus1()
    {
        using var dh = new DiffieHellman();
        var pMinusOne = DiffieHellman.DefaultP - 1;
        var raw = pMinusOne.ToByteArray(isUnsigned: true, isBigEndian: true);
        var padded = new byte[256];
        Buffer.BlockCopy(raw, 0, padded, 256 - raw.Length, raw.Length);
        Assert.Throws<CryptographicException>(() => dh.ComputeSharedSecret(padded));
    }

    [Fact]
    public void Constructor_RejectsSmallP()
    {
        Assert.Throws<ArgumentException>(() => new DiffieHellman(p: 4));
        Assert.Throws<ArgumentException>(() => new DiffieHellman(p: 3));
        Assert.Throws<ArgumentException>(() => new DiffieHellman(p: 2));
    }

    [Fact]
    public void Constructor_RejectsInvalidG()
    {
        Assert.Throws<ArgumentException>(() => new DiffieHellman(g: 1));
        Assert.Throws<ArgumentException>(() => new DiffieHellman(g: 0));
        Assert.Throws<ArgumentException>(() => new DiffieHellman(g: DiffieHellman.DefaultP - 1));
        Assert.Throws<ArgumentException>(() => new DiffieHellman(g: DiffieHellman.DefaultP));
    }

    [Fact]
    public void WorksWithSmallPrime_23_And_Generator_5()
    {
        using var alice = new DiffieHellman(p: 23, g: 5);
        using var bob = new DiffieHellman(p: 23, g: 5);

        var a = alice.GeneratePublicValue();
        var b = bob.GeneratePublicValue();

        var kA = alice.ComputeSharedSecret(b);
        var kB = bob.ComputeSharedSecret(a);

        Assert.True(kA.AsSpan().SequenceEqual(kB));
        Assert.Single(a);
    }

    [Fact]
    public void WorksWithSmallPrime_101_And_Generator_2()
    {
        using var alice = new DiffieHellman(p: 101, g: 2);
        using var bob = new DiffieHellman(p: 101, g: 2);

        var kA = alice.ComputeSharedSecret(bob.GeneratePublicValue());
        var kB = bob.ComputeSharedSecret(alice.GeneratePublicValue());

        Assert.True(kA.AsSpan().SequenceEqual(kB));
    }

    [Fact]
    public void Dispose_ZerosPrivateExponent_DoesNotThrow()
    {
        var dh = new DiffieHellman();
        dh.Dispose();
        dh.Dispose(); // повторный Dispose не должен падать
    }

    [Fact]
    public void DifferentPeers_ProduceDifferentSharedSecrets()
    {
        using var alice = new DiffieHellman();
        using var bob = new DiffieHellman();
        using var eve = new DiffieHellman();

        var kAliceBob = alice.ComputeSharedSecret(bob.GeneratePublicValue());
        var kAliceEve = alice.ComputeSharedSecret(eve.GeneratePublicValue());

        Assert.False(kAliceBob.AsSpan().SequenceEqual(kAliceEve));
    }
}