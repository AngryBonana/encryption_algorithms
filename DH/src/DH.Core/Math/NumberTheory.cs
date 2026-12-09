using System.Numerics;


namespace DH.Core.Math;

public static class NumberTheory
{
    public static BigInteger ModPow(BigInteger baseValue, BigInteger exponent, BigInteger modulus)
    {
        if (modulus == 1) return 0;
        BigInteger result = 1;
        baseValue %= modulus;
        while (exponent > 0)
        {
            if ((exponent & 1) == 1) result = (result * baseValue) % modulus;
            baseValue = (baseValue * baseValue) % modulus;
            exponent >>= 1;
        }
        return result;
    }

    public static BigInteger GcdClassic(BigInteger a, BigInteger b)
    {
        a = BigInteger.Abs(a); b = BigInteger.Abs(b);
        while (b != 0) (a, b) = (b, a % b);
        return a;
    }

    public static Dictionary<BigInteger, int> GetPrimeFactors(BigInteger n)
    {
        var factors = new Dictionary<BigInteger, int>();
        if (n <= 1) return factors;
        for (BigInteger p = 2; p * p <= n; p += (p == 2 ? 1 : 2))
        {
            while (n % p == 0)
            {
                factors[p] = factors.GetValueOrDefault(p) + 1;
                n /= p;
            }
        }
        if (n > 1) factors[n] = 1;
        return factors;
    }

    public static BigInteger EulerPhiByFactorization(BigInteger n)
    {
        var factors = GetPrimeFactors(n);
        BigInteger result = n;
        foreach (var p in factors.Keys)
            result = result / p * (p - 1);
        return result;
    }
}