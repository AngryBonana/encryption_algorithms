using System.Diagnostics;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using DH.Core.DH;
using DH.Core.Math;
using DES.Core;

namespace DH.Demo;

public static class Program
{
    public static void Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--child")
            RunChild();
        else
            RunDemo();
    }

    private static void RunDemo()
    {
        DemonstratePrimitiveRoots();
        DemonstrateDhExchange();
    }

    private static void DemonstratePrimitiveRoots()
    {
        Console.WriteLine("Первообразные корни");
        Console.WriteLine();

        for (int n = 2; n <= 30; n++)
        {
            var roots = PrimitiveRoots.GetPrimitiveRoots(n);
            if (roots is null)
            {
                Console.WriteLine($"n = {n,3}: корней нет");
            }
            else
            {
                var phiN = NumberTheory.EulerPhiByFactorization(n);
                var phiPhiN = NumberTheory.EulerPhiByFactorization(phiN);
                Console.WriteLine(
                    $"n = {n,3}: phi(n)={phiN,3}, phi(phi(n))={phiPhiN,2}, " +
                    $"корни: [{string.Join(", ", roots)}]");
            }
        }
        Console.WriteLine();

        int bigN = 99991;
        Console.WriteLine($"Для n = {bigN}");
        var phiBigN = NumberTheory.EulerPhiByFactorization(bigN);
        var phiPhiBigN = NumberTheory.EulerPhiByFactorization(phiBigN);
        Console.WriteLine($"n = {bigN}: phi(n)={phiBigN}, phi(phi(n))={phiPhiBigN},");
        var r = PrimitiveRoots.GetPrimitiveRoots(bigN);
        if (r is null)
        {
            Console.WriteLine("Нет корней");
        }
        else
        {
            Console.WriteLine("Первые десять");
            foreach (var i in r[0..10])
                Console.WriteLine(i);
        }
    }

    private static void DemonstrateDhExchange()
    {
        Console.WriteLine("Протокол Диффи-Хеллмана");
        Console.WriteLine();

        var psi = BuildChildStartInfo();
        Console.WriteLine($"Запуск дочернего процесса: {psi.FileName} {psi.Arguments}");
        Console.WriteLine();

        using var child = Process.Start(psi)
            ?? throw new InvalidOperationException("failed to start child process");

        var stdin  = child.StandardInput;
        var stdout = child.StandardOutput;

        try
        {
            using var dh = new DiffieHellman();

            var aPub = dh.GeneratePublicValue();
            stdin.WriteLine(Convert.ToBase64String(aPub));
            stdin.Flush();
            Console.WriteLine($"Родитель -> ребёнку: A ({aPub.Length} байт)");

            var bPubB64 = stdout.ReadLine()
                ?? throw new InvalidOperationException("no response from child");
            var bPub = Convert.FromBase64String(bPubB64);
            Console.WriteLine($"Родитель <- от ребёнка: B ({bPub.Length} байт)");

            var key = dh.ComputeSharedSecret(bPub);
            Console.WriteLine($"Общий ключ (KDF): {Convert.ToHexString(key)}");
            Console.WriteLine();

            var payloadB64 = stdout.ReadLine()
                ?? throw new InvalidOperationException("no encrypted message from child");
            var payload = Convert.FromBase64String(payloadB64);

            var iv = payload[..8];
            var ciphertext = payload[8..];
            Console.WriteLine($"Родитель <- от ребёнка: IV ({iv.Length} байт) + " +
                              $"шифртекст ({ciphertext.Length} байт)");

            var ctx = new SymmetricCryptoContext(
                new DesCipher(),
                key[0..8],
                DES.Core.Modes.CipherMode.OFB,
                DES.Core.Padding.PaddingMode.PKCS7,
                iv
            );
            ctx.Decrypt(ciphertext, out var plaintext);
            var message = Encoding.UTF8.GetString(plaintext);

            Console.WriteLine("Получено сообщение: " + message);
        }
        finally
        {
            if (!child.HasExited)
            {
                child.WaitForExit(5_000);
                if (!child.HasExited) child.Kill();
            }
        }
    }

    private static void RunChild()
    {
        var stdin  = Console.In;
        var stdout = Console.Out;

        using var dh = new DiffieHellman();

        var aPubB64 = stdin.ReadLine()
            ?? throw new InvalidOperationException("no public value from parent");
        var aPub = Convert.FromBase64String(aPubB64);

        var bPub = dh.GeneratePublicValue();
        stdout.WriteLine(Convert.ToBase64String(bPub));
        stdout.Flush();

        var key = dh.ComputeSharedSecret(aPub);

        var message = "Тестовое сообщение для шифрования";
        var plaintext = Encoding.UTF8.GetBytes(message);

        var iv = new byte[8];
        RandomNumberGenerator.Fill(iv);

        var ctx = new SymmetricCryptoContext(
            new DesCipher(),
            key[0..8],
            DES.Core.Modes.CipherMode.OFB,
            DES.Core.Padding.PaddingMode.PKCS7,
            iv
        );

        ctx.Encrypt(plaintext, out var ciphertext);

        var payload = new byte[8 + ciphertext.Length];
        Buffer.BlockCopy(iv, 0, payload, 0, 8);
        Buffer.BlockCopy(ciphertext, 0, payload, 8, ciphertext.Length);

        stdout.WriteLine(Convert.ToBase64String(payload));
        stdout.Flush();
    }

    private static ProcessStartInfo BuildChildStartInfo()
    {
        var processPath = Environment.ProcessPath
            ?? throw new InvalidOperationException("cannot determine process path");

        var processName = Path.GetFileNameWithoutExtension(processPath);
        string arguments;

        if (string.Equals(processName, "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            var dllPath = System.Reflection.Assembly.GetEntryAssembly()!.Location;
            arguments = $"\"{dllPath}\" --child";
        }
        else
        {
            arguments = "--child";
        }

        return new ProcessStartInfo
        {
            FileName = processPath,
            Arguments = arguments,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
    }
}