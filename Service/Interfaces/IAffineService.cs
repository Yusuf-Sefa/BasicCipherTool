
namespace BasicCipherTool.Service.Interfaces;

public interface IAffineService
{
    public string Encryption(string plainText, int a, int b);
    public string Decryption(string cipherText, int a, int b);
    public bool IsValidKey(int a);
    public string Cracking(string cipherText);
}