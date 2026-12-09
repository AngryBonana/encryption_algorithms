using System.Numerics;


namespace DH.Core.Math;

public static class PrimitiveRoots
{
    public static List<BigInteger>? GetPrimitiveRoots(BigInteger n)
    {
        if (n < 2) throw new ArgumentOutOfRangeException(nameof(n), "n must be at least 2");
        
        if (!HasPrimitiveRoots(n)) return null;

        List<BigInteger> primitiveRoots = new List<BigInteger>();

        if (n == 2)
        {
            primitiveRoots.Add(new BigInteger(1));
            return primitiveRoots;
        }

        BigInteger phi = NumberTheory.EulerPhiByFactorization(n);
        var primeFactors = NumberTheory.GetPrimeFactors(phi);


        for (BigInteger g = 2; g < n; g++)
        {
            if (NumberTheory.GcdClassic(g, n) != 1) continue;
            bool isPrimitiveRoot = true;
            foreach(BigInteger q in primeFactors.Keys)
            {
                if (NumberTheory.ModPow(g, phi / q, n) == 1)
                {
                    isPrimitiveRoot = false;
                    break;
                }
            }
            if (isPrimitiveRoot)
            {
                primitiveRoots.Add(g);
                break;
            }
        }

        if (primitiveRoots.Count == 0)
            return null;

        // k = 1 уже в списке
        for (BigInteger k = 2; k < phi; k++)
        {
            if (NumberTheory.GcdClassic(k, phi) == 1) primitiveRoots.Add(NumberTheory.ModPow(primitiveRoots[0], k, n));
        }

        return primitiveRoots;
    }

    public static bool HasPrimitiveRoots(BigInteger n)
    {
        if (n < 2) return false;
        if (n == 2 || n == 4) return true;
        n = (n % 2 == 0) ? n / 2 : n;
        if (n % 2 == 0) return false;
        BigInteger firstPrime = 0;
        for (BigInteger i = 3; i * i <= n; i += 2)
        {
            if (n % i == 0)
            {
                firstPrime = i;
                break;
            }
        }
        if (firstPrime == 0) firstPrime = n;
        while (n % firstPrime == 0) n /= firstPrime;
        return n == 1 ? true : false;


    }

}