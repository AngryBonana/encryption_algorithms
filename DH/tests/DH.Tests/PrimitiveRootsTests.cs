using System.Numerics;
using Xunit;
using DH.Core.Math;

namespace DH.Tests;

public class PrimitiveRootsTests
{
    [Theory]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(9)]     // 3^2
    [InlineData(14)]    // 2·7
    [InlineData(18)]    // 2·3^2
    [InlineData(25)]    // 5^2
    [InlineData(27)]    // 3^3
    [InlineData(50)]    // 2·5^2
    [InlineData(97)]    // простое
    [InlineData(101)]   // простое
    public void HasPrimitiveRoots_True(int n)
        => Assert.True(PrimitiveRoots.HasPrimitiveRoots(n));

    [Theory]
    [InlineData(1)]
    [InlineData(0)]
    [InlineData(8)]     // 2^3
    [InlineData(12)]    // 2^2·3
    [InlineData(15)]    // 3·5
    [InlineData(16)]    // 2^4
    [InlineData(24)]    // 2^3·3
    [InlineData(30)]    // 2·3·5
    [InlineData(36)]    // 2^2·3^2
    [InlineData(100)]   // 2^2·5^2
    public void HasPrimitiveRoots_False(int n)
        => Assert.False(PrimitiveRoots.HasPrimitiveRoots(n));

    [Fact]
    public void GetPrimitiveRoots_NLessThan2_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimitiveRoots.GetPrimitiveRoots(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => PrimitiveRoots.GetPrimitiveRoots(0));
    }

    [Fact]
    public void GetPrimitiveRoots_2_Returns_1()
    {
        Assert.Equal(new[] { BigInteger.One }, PrimitiveRoots.GetPrimitiveRoots(2)!);
    }

    [Fact]
    public void GetPrimitiveRoots_3_Returns_2()
    {
        Assert.Equal(new[] { new BigInteger(2) }, PrimitiveRoots.GetPrimitiveRoots(3)!);
    }

    [Fact]
    public void GetPrimitiveRoots_4_Returns_3()
    {
        Assert.Equal(new[] { new BigInteger(3) }, PrimitiveRoots.GetPrimitiveRoots(4)!);
    }

    [Fact]
    public void GetPrimitiveRoots_5_Returns_2_3()
    {
        var roots = PrimitiveRoots.GetPrimitiveRoots(5)!;
        Assert.Equal(new[] { new BigInteger(2), new BigInteger(3) }, roots.OrderBy(x => x));
    }

    [Fact]
    public void GetPrimitiveRoots_7_Returns_3_5()
    {
        var roots = PrimitiveRoots.GetPrimitiveRoots(7)!;
        Assert.Equal(new[] { new BigInteger(3), new BigInteger(5) }, roots.OrderBy(x => x));
    }

    [Fact]
    public void GetPrimitiveRoots_NoRoots_ReturnsNull()
    {
        Assert.Null(PrimitiveRoots.GetPrimitiveRoots(8));
        Assert.Null(PrimitiveRoots.GetPrimitiveRoots(12));
        Assert.Null(PrimitiveRoots.GetPrimitiveRoots(15));
        Assert.Null(PrimitiveRoots.GetPrimitiveRoots(100));
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(14)]
    [InlineData(18)]
    [InlineData(22)]
    [InlineData(23)]
    [InlineData(25)]
    public void GetPrimitiveRoots_Count_MatchesEulerPhiPhi(int n)
    {
        var roots = PrimitiveRoots.GetPrimitiveRoots(n);
        Assert.NotNull(roots);

        var phiN = NumberTheory.EulerPhiByFactorization(n);
        var phiPhiN = NumberTheory.EulerPhiByFactorization(phiN);

        Assert.Equal((int)phiPhiN, roots!.Count);
    }

    [Theory]
    [InlineData(5)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(14)]
    [InlineData(18)]
    [InlineData(23)]
    public void GetPrimitiveRoots_EachRoot_HasOrderPhi(int n)
    {
        var roots = PrimitiveRoots.GetPrimitiveRoots(n)!;
        var phi = NumberTheory.EulerPhiByFactorization(n);
        var primeFactors = NumberTheory.GetPrimeFactors(phi);

        foreach (var g in roots)
        {
            // g^phi(n) == 1
            Assert.Equal(BigInteger.One, NumberTheory.ModPow(g, phi, n));

            // и ни для одного q | phi(n) нет g^(phi/q) == 1
            foreach (var q in primeFactors.Keys)
                Assert.NotEqual(BigInteger.One, NumberTheory.ModPow(g, phi / q, n));
        }
    }

    [Fact]
    public void GetPrimitiveRoots_AllDistinct()
    {
        var roots = PrimitiveRoots.GetPrimitiveRoots(97)!;
        Assert.Equal(roots.Count, roots.Distinct().Count());
    }
}