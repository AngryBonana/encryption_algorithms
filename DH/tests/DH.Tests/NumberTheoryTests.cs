using System.Numerics;
using Xunit;
using DH.Core.Math;

namespace DH.Tests;

public class NumberTheoryTests
{
    [Theory]
    [InlineData(2, 10, 1000, 24)]
    [InlineData(5, 0, 7, 1)]      // x^0 = 1
    [InlineData(0, 0, 7, 1)]
    [InlineData(3, 1, 7, 3)]
    [InlineData(7, 2, 1, 0)]      // mod 1 → 0
    [InlineData(3, 100, 7, 4)]    // 3^6 ≡ 1, 100 = 16·6+4, 3^4 = 81 ≡ 4
    [InlineData(2, 0, 5, 1)]
    public void ModPow_Matches(long b, long e, long m, long expected)
    {
        Assert.Equal(expected, (long)NumberTheory.ModPow(b, e, m));
    }

    [Fact]
    public void ModPow_MatchesDotNet_OnLargeRandomValues()
    {
        var rng = new Random(42);
        for (int i = 0; i < 100; i++)
        {
            var b = new BigInteger(rng.Next(2, 1_000_000));
            var e = new BigInteger(rng.Next(0, 10_000));
            var m = new BigInteger(rng.Next(2, 1_000_000));

            Assert.Equal(BigInteger.ModPow(b, e, m), NumberTheory.ModPow(b, e, m));
        }
    }

    [Theory]
    [InlineData(48, 36, 12)]
    [InlineData(17, 13, 1)]
    [InlineData(0, 5, 5)]
    [InlineData(5, 0, 5)]
    [InlineData(-48, 36, 12)]     // Abs
    [InlineData(-48, -36, 12)]
    [InlineData(0, 0, 0)]
    public void Gcd_Matches(long a, long b, long expected)
    {
        Assert.Equal(expected, (long)NumberTheory.GcdClassic(a, b));
    }

    [Fact]
    public void GetPrimeFactors_12()
    {
        var f = NumberTheory.GetPrimeFactors(12);
        Assert.Equal(2, f.Count);
        Assert.Equal(2, f[2]);
        Assert.Equal(1, f[3]);
    }

    [Fact]
    public void GetPrimeFactors_Prime()
    {
        var f = NumberTheory.GetPrimeFactors(97);
        Assert.Single(f);
        Assert.Equal(1, f[97]);
    }

    [Fact]
    public void GetPrimeFactors_One_Empty()
    {
        Assert.Empty(NumberTheory.GetPrimeFactors(1));
    }

    [Fact]
    public void GetPrimeFactors_Zero_Empty()
    {
        Assert.Empty(NumberTheory.GetPrimeFactors(0));
    }

    [Fact]
    public void GetPrimeFactors_60()
    {
        var f = NumberTheory.GetPrimeFactors(60);
        Assert.Equal(2, f[2]);
        Assert.Equal(1, f[3]);
        Assert.Equal(1, f[5]);
    }

    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 1)]
    [InlineData(3, 2)]
    [InlineData(4, 2)]
    [InlineData(12, 4)]
    [InlineData(23, 22)]
    [InlineData(100, 40)]
    [InlineData(97, 96)]
    public void EulerPhi_Matches(int n, int expected)
    {
        Assert.Equal(expected, (int)NumberTheory.EulerPhiByFactorization(n));
    }
}