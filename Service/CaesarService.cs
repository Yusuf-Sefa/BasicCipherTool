
using System.Text;
using BasicCipherTool.Service.Interfaces;

namespace BasicCipherTool.Service;

public class CaesarService : ICaesarService
{

    private const string LowerAlphabet = "abcçdefgğhıijklmnoöprsştuüvyz";
    private const string UpperAlphabet = "ABCÇDEFGĞHIİJKLMNOÖPRSŞTUÜVYZ";
    private const int AlphabetLength = 29;

    public string Encryption(string plainText, int key)
    {
        if (string.IsNullOrEmpty(plainText))
                return string.Empty;

        int shift = ((key % AlphabetLength) + AlphabetLength) % AlphabetLength;
        var result = new StringBuilder(plainText.Length);

        foreach (char c in plainText)
        {
            if (char.IsWhiteSpace(c))
                continue;

            int upperIndex = UpperAlphabet.IndexOf(c);
            if (upperIndex >= 0)
            {
                int newIndex = (upperIndex + shift) % AlphabetLength;
                result.Append(UpperAlphabet[newIndex]);
                continue;
            }

            int lowerIndex = LowerAlphabet.IndexOf(c);
            if (lowerIndex >= 0)
            {
                int newIndex = (lowerIndex + shift) % AlphabetLength;
                result.Append(LowerAlphabet[newIndex]);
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
        throw new NotImplementedException();
    }
}