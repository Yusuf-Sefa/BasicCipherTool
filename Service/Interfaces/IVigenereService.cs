
namespace BasicCipherTool.Service.Interfaces;

public interface IVigenereService
{
    string Encryption(string plainText, string key);
    string Decryption(string cipherText, string key);
    string Cracking(string cipherText);
}