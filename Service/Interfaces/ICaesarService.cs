
namespace BasicCipherTool.Service.Interfaces;

public interface ICaesarService
{
    public string Encryption(string plainText, int key);
    public string Decryption(string cipherText, int key);
    public string Cracking(string cipherText);
}