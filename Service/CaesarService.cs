
using System.Globalization;
using System.Text;
using BasicCipherTool.Service.Interfaces;

namespace BasicCipherTool.Service;

public class CaesarService : ICaesarService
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
    private static readonly HashSet<string> CommonTurkishWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "ve", "bir", "bu", "da", "de", "ile", "için", "ne", "o", "mi", "mı", "mu", "mü",
        "ama", "fakat", "ancak", "gibi", "kadar", "daha", "çok", "az", "en", "her",
        "ben", "sen", "biz", "siz", "onlar", "şu", "olan", "olarak", "var", "yok",
        "değil", "evet", "hayır", "nasıl", "neden", "niçin", "nerede", "ne zaman",
        "zaman", "gün", "yıl", "iş", "şey", "yer", "kişi", "insan", "kendi", "tüm",
        "bütün", "sonra", "önce", "şimdi", "burada", "orada", "son", "ilk", "yeni",
        "eski", "büyük", "küçük", "iyi", "kötü", "güzel", "doğru", "yanlış", "hem",
        "ya", "veya", "veyahut", "eğer", "ise", "çünkü", "sadece", "yalnız", "artık"
    };

    private readonly AlphabetSettings _alphabet;

    public CaesarService(AlphabetSettings alphabet) => _alphabet = alphabet;

    
    public string Encryption(string plainText, int key)
    {
        if (string.IsNullOrEmpty(plainText))
                return string.Empty;

        int shift = ((key % _alphabet.Length) + _alphabet.Length) % _alphabet.Length;
        var result = new StringBuilder(plainText.Length);

        foreach (char c in plainText)
        {
            if (char.IsWhiteSpace(c))
                continue;

            int upperIndex = _alphabet.Uppercase.IndexOf(c);
            if (upperIndex >= 0)
            {
                int newIndex = (upperIndex + shift) % _alphabet.Length;
                result.Append(_alphabet.Uppercase[newIndex]);
                continue;
            }

            int lowerIndex = _alphabet.Lowercase.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int newIndex = (lowerIndex + shift) % _alphabet.Length;
                result.Append(_alphabet.Lowercase[newIndex]);
                continue;
            }

            result.Append(c);
        }

        return result.ToString();
    }

    public string Decryption(string cipherText, int key)
        => Encryption(cipherText, -key);

    public string Cracking(string cipherText)
    {
        if (string.IsNullOrWhiteSpace(cipherText))
            return string.Empty;

        string bestCandidate = cipherText;
        double bestScore = double.MaxValue; // düşük puan = daha iyi

        for (int shift = 1; shift < _alphabet.Length; shift++)
        {
            string candidate = Decryption(cipherText, shift);
            double score = ChiSquare(candidate) - 2.0 * SubstringBonus(candidate);

            if (score < bestScore)
            {
                bestScore = score;
                bestCandidate = candidate;
            }
        }

        return bestCandidate;
    }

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