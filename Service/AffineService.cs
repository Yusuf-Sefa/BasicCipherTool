
using System.Text;
using BasicCipherTool.Service.Interfaces;

namespace BasicCipherTool.Service;

public sealed class AffineService : IAffineService
{

    private static readonly HashSet<string> CommonTurkishWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "ve", "bir", "bu", "da", "de", "ile", "için", "ne", "o", "mi", "mı", "mu", "mü",
        "ama", "fakat", "ancak", "gibi", "kadar", "daha", "çok", "az", "en", "her",
        "ben", "sen", "biz", "siz", "onlar", "şu", "olan", "olarak", "var", "yok",
        "değil", "evet", "hayır", "nasıl", "neden", "niçin", "nerede", "zaman",
        "gün", "yıl", "iş", "şey", "yer", "kişi", "insan", "kendi", "tüm", "bütün",
        "sonra", "önce", "şimdi", "burada", "orada", "son", "ilk", "yeni", "eski",
        "büyük", "küçük", "iyi", "kötü", "güzel", "doğru", "yanlış", "hem", "ya",
        "veya", "eğer", "ise", "çünkü", "sadece", "yalnız", "artık"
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
        string bestCandidate = string.Empty;
        int bestScore = -1;

        for (int a = 1; a < m; a++)
        {
            if (Gcd(a, m) != 1)
                continue;

            for (int b = 0; b < m; b++)
            {
                if (a == 1 && b == 0)
                    continue;

                string candidate = Decryption(cipherText, a, b);
                int score = ScoreTurkishText(candidate);

                if (score > bestScore)
                {
                    bestScore = score;
                    bestCandidate = candidate;
                }
            }
        }

        return bestScore > 0 ? bestCandidate : Decryption(cipherText, 1, 1);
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

    private static int ScoreTurkishText(string text)
    {
        char[] separators = text.Where(c => !char.IsLetter(c) && !char.IsWhiteSpace(c))
                                .Distinct()
                                .Concat(new[] { ' ', '\t', '\r', '\n' })
                                .ToArray();

        string[] tokens = text.Split(separators, StringSplitOptions.RemoveEmptyEntries);
        int score = 0;

        foreach (string token in tokens)
        {
            if (CommonTurkishWords.Contains(token))
            {
                score += token.Length >= 3 ? token.Length : 1;
            }
        }

        return score;
    }
}