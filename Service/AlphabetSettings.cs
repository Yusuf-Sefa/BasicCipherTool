
namespace BasicCipherTool.Service;

public sealed class AlphabetSettings
{
    public required string Lowercase {get; set;} 
    public required string Uppercase {get; set;}

    public int Length => Lowercase.Length;
}