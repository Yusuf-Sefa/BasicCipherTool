
using System.Globalization;
using System.Text;
using BasicCipherTool.Service.Interfaces;

namespace BasicCipherTool.Service;

public sealed class AffineService : IAffineService
{
    private static readonly CultureInfo TrCulture = new("tr-TR");

    private static readonly Dictionary<char, double> TurkishFrequencies = new()
    {
        ['A'] = 11.92, ['B'] = 2.84, ['C'] = 0.96, ['Ç'] = 1.15, ['D'] = 4.71,
        ['E'] = 8.91,  ['F'] = 0.46, ['G'] = 1.25, ['Ğ'] = 1.12, ['H'] = 1.22,
        ['I'] = 5.12,  ['İ'] = 8.60, ['J'] = 0.03, ['K'] = 4.68, ['L'] = 5.92,
        ['M'] = 3.75,  ['N'] = 7.48, ['O'] = 2.47, ['Ö'] = 0.78, ['P'] = 0.79,
        ['R'] = 6.95,  ['S'] = 3.01, ['Ş'] = 1.78, ['T'] = 3.01, ['U'] = 3.24,
        ['Ü'] = 1.98,  ['V'] = 0.96, ['Y'] = 3.36, ['Z'] = 1.50
    };

    private static readonly string[] CommonSubstrings =
    {
        "bir", "için", "ile", "olan", "olarak", "gibi", "kadar", "daha", "çok",
        "değil", "ama", "ancak", "sonra", "önce", "şimdi", "büyük", "küçük",
        "güzel", "zaman", "insan", "kendi", "bütün", "çünkü", "sadece",
        "lar", "ler", "yor", "dır", "dir", "mak", "mek", "ını", "ini"
    };

    private readonly AlphabetSettings _alphabet;

    public AffineService(AlphabetSettings alphabet)
        => _alphabet = alphabet;

    public bool IsValidKey(int a)
    {
        int m = _alphabet.Length;
        int normalizedA = NormalizeMod(a, m);
        return Gcd(normalizedA, m) == 1;
    }

    public string Encryption(string plainText, int a, int b)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        int m = _alphabet.Length;
        int keyA = NormalizeMod(a, m);
        int keyB = NormalizeMod(b, m);

        if (Gcd(keyA, m) != 1)
            throw new ArgumentException($"Anahtar 'a' ({a}), alfabe uzunluğu ({m}) ile aralarında asal olmalıdır.", nameof(a));

        var result = new StringBuilder(plainText.Length);

        foreach (char c in plainText)
        {
            if (char.IsWhiteSpace(c))
                continue;

            int upperIndex = _alphabet.Uppercase.IndexOf(c);
            if (upperIndex >= 0)
            {
                int encryptedIndex = NormalizeMod(keyA * upperIndex + keyB, m);
                result.Append(_alphabet.Uppercase[encryptedIndex]);
                continue;
            }

            int lowerIndex = _alphabet.Lowercase.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int encryptedIndex = NormalizeMod(keyA * lowerIndex + keyB, m);
                result.Append(_alphabet.Lowercase[encryptedIndex]);
                continue;
            }

            result.Append(c);
        }

        return result.ToString();
    }
    public string Decryption(string cipherText, int a, int b)
    {
        if (string.IsNullOrEmpty(cipherText))
            return string.Empty;

        int m = _alphabet.Length;
        int keyA = NormalizeMod(a, m);
        int keyB = NormalizeMod(b, m);
        int modInverseA = ModInverse(keyA, m);

        var result = new StringBuilder(cipherText.Length);

        foreach (char c in cipherText)
        {
            int upperIndex = _alphabet.Uppercase.IndexOf(c);
            if (upperIndex >= 0)
            {
                int decryptedIndex = NormalizeMod(modInverseA * (upperIndex - keyB), m);
                result.Append(_alphabet.Uppercase[decryptedIndex]);
                continue;
            }

            int lowerIndex = _alphabet.Lowercase.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int decryptedIndex = NormalizeMod(modInverseA * (lowerIndex - keyB), m);
                result.Append(_alphabet.Lowercase[decryptedIndex]);
                continue;
            }

            result.Append(c);
        }

        return result.ToString();
    }
    public string Cracking(string cipherText)
    {
        if (string.IsNullOrWhiteSpace(cipherText))
            return string.Empty;

        int m = _alphabet.Length;
        string bestCandidate = cipherText;
        double bestScore = double.MaxValue; // düşük puan = daha iyi

        for (int a = 1; a < m; a++)
        {
            if (Gcd(a, m) != 1)
                continue;

            for (int b = 0; b < m; b++)
            {
                if (a == 1 && b == 0)
                    continue;

                string candidate = Decryption(cipherText, a, b);
                double score = ChiSquare(candidate) - 2.0 * SubstringBonus(candidate);

                if (score < bestScore)
                {
                    bestScore = score;
                    bestCandidate = candidate;
                }
            }
        }

        return bestCandidate;
    }

    private static int ModInverse(int a, int m)
    {
        int m0 = m;
        int x0 = 0;
        int x1 = 1;

        if (m == 1)
            return 0;

        while (a > 1)
        {
            int q = a / m;
            int t = m;

            m = a % m;
            a = t;

            t = x0;
            x0 = x1 - q * x0;
            x1 = t;
        }

        if (a != 1)
            throw new ArgumentException($"Anahtar 'a' için modüler ters bulunamadı (gcd != 1).", nameof(a));

        return x1 < 0 ? x1 + m0 : x1;
    }

    private static int Gcd(int a, int b)
    {
        while (b != 0)
        {
            int temp = b;
            b = a % b;
            a = temp;
        }
        return a;
    }

    private static int NormalizeMod(int value, int modulus)
        => ((value % modulus) + modulus) % modulus;

    private double ChiSquare(string text)
    {
        var counts = new int[_alphabet.Length];
        int total = 0;

        foreach (char c in text)
        {
            int idx = _alphabet.Uppercase.IndexOf(c);
            if (idx < 0) idx = _alphabet.Lowercase.IndexOf(c);
            if (idx < 0) continue;

            counts[idx]++;
            total++;
        }

        if (total == 0)
            return double.MaxValue;

        double chi = 0;
        for (int i = 0; i < _alphabet.Length; i++)
        {
            char letter = _alphabet.Uppercase[i];
            double pct = TurkishFrequencies.TryGetValue(letter, out var f) ? f : 0.01;
            double expected = total * pct / 100.0;
            double diff = counts[i] - expected;
            chi += diff * diff / expected;
        }

        return chi;
    }

    private static double SubstringBonus(string text)
    {
        string lower = text.ToLower(TrCulture);
        double bonus = 0;

        foreach (string word in CommonSubstrings)
        {
            int index = 0;
            while ((index = lower.IndexOf(word, index, StringComparison.Ordinal)) >= 0)
            {
                bonus += word.Length;
                index += word.Length;
            }
        }

        return bonus;
    }

}