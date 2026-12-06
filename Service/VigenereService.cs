
namespace BasicCipherTool.Service;

using System.Text;
using BasicCipherTool.Service.Interfaces;

public sealed class VigenereService : IVigenereService
{
    private readonly AlphabetSettings _alphabet;

    private static readonly Dictionary<char, double> TurkishLetterFrequencies = new()
    {
        ['a'] = 11.92, ['e'] = 8.91, ['i'] = 8.60, ['n'] = 7.49, ['r'] = 6.72,
        ['l'] = 5.92, ['ı'] = 5.11, ['d'] = 4.70, ['k'] = 4.68, ['m'] = 3.75,
        ['y'] = 3.34, ['t'] = 3.01, ['ü'] = 2.85, ['s'] = 2.75, ['b'] = 2.44,
        ['o'] = 2.45, ['u'] = 2.43, ['ş'] = 1.95, ['z'] = 1.50, ['v'] = 0.96,
        ['ç'] = 1.15, ['ğ'] = 1.13, ['p'] = 0.89, ['h'] = 0.74, ['g'] = 1.25,
        ['c'] = 0.96, ['ö'] = 0.87, ['f'] = 0.46, ['j'] = 0.03
    };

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

    public VigenereService(AlphabetSettings alphabet)
        => _alphabet = alphabet ?? throw new ArgumentNullException(nameof(alphabet));

    public string Encryption(string plainText, string key)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        int[] keyShifts = ExtractKeyShifts(key);
        if (keyShifts.Length == 0)
            throw new ArgumentException("Anahtar kelime en az bir geçerli alfabe harfi içermelidir.", nameof(key));

        int mod = _alphabet.Length;
        var result = new StringBuilder(plainText.Length);
        int keyIndex = 0;

        foreach (char c in plainText)
        {
            int upperIndex = _alphabet.Uppercase.IndexOf(c);
            if (upperIndex >= 0)
            {
                int shift = keyShifts[keyIndex % keyShifts.Length];
                int newIndex = NormalizeMod(upperIndex + shift, mod);
                result.Append(_alphabet.Uppercase[newIndex]);
                keyIndex++;
                continue;
            }

            int lowerIndex = _alphabet.Lowercase.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int shift = keyShifts[keyIndex % keyShifts.Length];
                int newIndex = NormalizeMod(lowerIndex + shift, mod);
                result.Append(_alphabet.Lowercase[newIndex]);
                keyIndex++;
                continue;
            }

            result.Append(c);
        }

        return result.ToString();
    }

    public string Decryption(string cipherText, string key)
    {
        if (string.IsNullOrEmpty(cipherText))
            return string.Empty;

        int[] keyShifts = ExtractKeyShifts(key);
        if (keyShifts.Length == 0)
            throw new ArgumentException("Anahtar kelime en az bir geçerli alfabe harfi içermelidir.", nameof(key));

        int mod = _alphabet.Length;
        var result = new StringBuilder(cipherText.Length);
        int keyIndex = 0;

        foreach (char c in cipherText)
        {
            int upperIndex = _alphabet.Uppercase.IndexOf(c);
            if (upperIndex >= 0)
            {
                int shift = keyShifts[keyIndex % keyShifts.Length];
                int newIndex = NormalizeMod(upperIndex - shift, mod);
                result.Append(_alphabet.Uppercase[newIndex]);
                keyIndex++;
                continue;
            }

            int lowerIndex = _alphabet.Lowercase.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int shift = keyShifts[keyIndex % keyShifts.Length];
                int newIndex = NormalizeMod(lowerIndex - shift, mod);
                result.Append(_alphabet.Lowercase[newIndex]);
                keyIndex++;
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

        List<int> cipherIndices = ExtractAlphabetIndices(cipherText);
        if (cipherIndices.Count == 0)
            return cipherText;

        int mod = _alphabet.Length;
        int maxKeyLength = Math.Min(12, cipherIndices.Count);

        string bestPlainText = string.Empty;
        double bestOverallScore = double.NegativeInfinity;

        for (int keyLen = 1; keyLen <= maxKeyLength; keyLen++)
        {
            var keyBuilder = new StringBuilder(keyLen);

            // Her sütun (i % keyLen) tek bir kaydırma (Sezar) gibi davranır
            for (int col = 0; col < keyLen; col++)
            {
                int bestShift = 0;
                double bestColScore = double.NegativeInfinity;

                for (int shift = 0; shift < mod; shift++)
                {
                    double colScore = ScoreColumnShift(cipherIndices, col, keyLen, shift, mod);
                    if (colScore > bestColScore)
                    {
                        bestColScore = colScore;
                        bestShift = shift;
                    }
                }

                keyBuilder.Append(_alphabet.Lowercase[bestShift]);
            }

            string candidateKey = keyBuilder.ToString();
            string candidatePlainText = Decryption(cipherText, candidateKey);

            // Anahtar uzunluğu arttıkça kısa metinlerde aşırı uyum (overfitting) olmaması için hafif ceza
            double wordScore = ScoreTurkishWords(candidatePlainText) * 10.0;
            double freqScore = ScoreTextFrequency(candidatePlainText);
            double totalScore = wordScore + freqScore - (keyLen * 0.5);

            if (totalScore > bestOverallScore)
            {
                bestOverallScore = totalScore;
                bestPlainText = candidatePlainText;
            }
        }

        return bestPlainText;
    }

    private int[] ExtractKeyShifts(string key)
    {
        if (string.IsNullOrWhiteSpace(key))
            return Array.Empty<int>();

        var shifts = new List<int>(key.Length);
        foreach (char c in key)
        {
            int upperIdx = _alphabet.Uppercase.IndexOf(c);
            if (upperIdx >= 0)
            {
                shifts.Add(upperIdx);
                continue;
            }

            int lowerIdx = _alphabet.Lowercase.IndexOf(c);
            if (lowerIdx >= 0)
            {
                shifts.Add(lowerIdx);
            }
        }

        return shifts.ToArray();
    }

    private List<int> ExtractAlphabetIndices(string text)
    {
        var indices = new List<int>(text.Length);
        foreach (char c in text)
        {
            int upperIdx = _alphabet.Uppercase.IndexOf(c);
            if (upperIdx >= 0)
            {
                indices.Add(upperIdx);
                continue;
            }

            int lowerIdx = _alphabet.Lowercase.IndexOf(c);
            if (lowerIdx >= 0)
            {
                indices.Add(lowerIdx);
            }
        }
        return indices;
    }

    private double ScoreColumnShift(List<int> indices, int col, int keyLen, int shift, int mod)
    {
        double score = 0;
        for (int i = col; i < indices.Count; i += keyLen)
        {
            int plainIdx = NormalizeMod(indices[i] - shift, mod);
            char lowerChar = _alphabet.Lowercase[plainIdx];
            if (TurkishLetterFrequencies.TryGetValue(lowerChar, out double freq))
            {
                score += freq;
            }
        }
        return score;
    }

    private double ScoreTextFrequency(string text)
    {
        double score = 0;
        foreach (char c in text)
        {
            int upperIdx = _alphabet.Uppercase.IndexOf(c);
            char? lower = upperIdx >= 0 ? _alphabet.Lowercase[upperIdx]
                        : _alphabet.Lowercase.IndexOf(c) >= 0 ? c
                        : null;

            if (lower.HasValue && TurkishLetterFrequencies.TryGetValue(lower.Value, out double freq))
            {
                score += freq;
            }
        }
        return score;
    }

    private static int ScoreTurkishWords(string text)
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

    private static int NormalizeMod(int value, int modulus)
        => ((value % modulus) + modulus) % modulus;
}