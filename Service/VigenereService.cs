
namespace BasicCipherTool.Service;

using System.Text;
using BasicCipherTool.Service.Interfaces;

public sealed class VigenereService : IVigenereService
{
    private const int MaxKeyLength = 16;
    private const int MinLettersPerColumn = 4;
    private const double IcTolerance = 0.90; 

    private readonly AlphabetSettings _alphabet;
    private readonly double[] _expected;

    private static readonly Dictionary<char, double> TurkishLetterFrequencies = new()
    {
        ['a'] = 11.92, ['e'] = 8.91, ['i'] = 8.60, ['n'] = 7.49, ['r'] = 6.72,
        ['l'] = 5.92, ['ı'] = 5.11, ['d'] = 4.70, ['k'] = 4.68, ['m'] = 3.75,
        ['y'] = 3.34, ['t'] = 3.01, ['ü'] = 2.85, ['s'] = 2.75, ['b'] = 2.44,
        ['o'] = 2.45, ['u'] = 2.43, ['ş'] = 1.95, ['z'] = 1.50, ['v'] = 0.96,
        ['ç'] = 1.15, ['ğ'] = 1.13, ['p'] = 0.89, ['h'] = 0.74, ['g'] = 1.25,
        ['c'] = 0.96, ['ö'] = 0.87, ['f'] = 0.46, ['j'] = 0.03
    };

    public VigenereService(AlphabetSettings alphabet)
    {
        _alphabet = alphabet ?? throw new ArgumentNullException(nameof(alphabet));

        _expected = new double[_alphabet.Length];
        double sum = 0;
        for (int i = 0; i < _alphabet.Length; i++)
        {
            double f = TurkishLetterFrequencies.TryGetValue(_alphabet.Lowercase[i], out double v) ? v : 0.01;
            _expected[i] = f;
            sum += f;
        }
        for (int i = 0; i < _expected.Length; i++)
            _expected[i] /= sum;
    }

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
            if (char.IsWhiteSpace(c))
                continue;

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

        int[] indices = ExtractAlphabetIndices(cipherText);
        if (indices.Length == 0)
            return cipherText;

        // Her sütunda en az MinLettersPerColumn harf kalsın ki istatistik anlamlı olsun
        int maxKeyLen = Math.Max(1, Math.Min(MaxKeyLength, indices.Length / MinLettersPerColumn));

        // 1) Her anahtar uzunluğu için sütunların ortalama IC değeri
        var icByLength = new double[maxKeyLen + 1];
        double bestIc = 0;
        for (int len = 1; len <= maxKeyLen; len++)
        {
            icByLength[len] = AverageColumnIc(indices, len);
            bestIc = Math.Max(bestIc, icByLength[len]);
        }

        // 2) En yüksek IC'ye yakın olan en KISA uzunluğu seç (katları da yüksek çıkar)
        int keyLen = 1;
        for (int len = 1; len <= maxKeyLen; len++)
        {
            if (icByLength[len] >= bestIc * IcTolerance)
            {
                keyLen = len;
                break;
            }
        }

        // 3) Her sütun için kaydırmayı ki-kare ile bul ve çöz
        string key = RecoverKey(indices, keyLen);
        return Decryption(cipherText, key);
    }

    private double AverageColumnIc(int[] indices, int keyLen)
    {
        var counts = new int[_alphabet.Length];
        double total = 0;
        int used = 0;

        for (int col = 0; col < keyLen; col++)
        {
            Array.Clear(counts, 0, counts.Length);
            int n = 0;
            for (int i = col; i < indices.Length; i += keyLen)
            {
                counts[indices[i]]++;
                n++;
            }

            if (n < 2)
                continue;

            long sum = 0;
            foreach (int c in counts)
                sum += (long)c * (c - 1);

            total += (double)sum / ((long)n * (n - 1));
            used++;
        }

        return used == 0 ? 0 : total / used;
    }

    private string RecoverKey(int[] indices, int keyLen)
    {
        int mod = _alphabet.Length;
        var key = new StringBuilder(keyLen);
        var counts = new int[mod];

        for (int col = 0; col < keyLen; col++)
        {
            Array.Clear(counts, 0, counts.Length);
            int n = 0;
            for (int i = col; i < indices.Length; i += keyLen)
            {
                counts[indices[i]]++;
                n++;
            }

            int bestShift = 0;
            double bestChi = double.MaxValue;

            for (int shift = 0; shift < mod; shift++)
            {
                double chi = 0;
                for (int p = 0; p < mod; p++)
                {
                    // Düz metin harfi p ise, şifreli metinde (p + shift) % mod görülür
                    int observed = counts[(p + shift) % mod];
                    double expected = n * _expected[p];
                    double diff = observed - expected;
                    chi += diff * diff / expected;
                }

                if (chi < bestChi)
                {
                    bestChi = chi;
                    bestShift = shift;
                }
            }

            key.Append(_alphabet.Lowercase[bestShift]);
        }

        return key.ToString();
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

    private int[] ExtractAlphabetIndices(string text)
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
        return indices.ToArray();
    }

    private static int NormalizeMod(int value, int modulus)
        => ((value % modulus) + modulus) % modulus;
}