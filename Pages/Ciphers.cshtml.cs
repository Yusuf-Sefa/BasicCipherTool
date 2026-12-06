using System.ComponentModel.DataAnnotations;
using BasicCipherTool.Service.Interfaces;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

public class CiphersModel : PageModel
{
    private readonly ICaesarService _caesarService;
    private readonly IAffineService _affineService;
    private readonly IVigenereService _vigenereService;

    public CiphersModel(
        ICaesarService caesarService,
        IAffineService affineService,
        IVigenereService vigenereService)
    {
        _caesarService = caesarService;
        _affineService = affineService;
        _vigenereService = vigenereService;
    }

    [BindProperty]
    public string SelectedAlgorithm { get; set; } = "Caesar";

    [BindProperty]
    public string SelectedOperation { get; set; } = "Encrypt";

    [BindProperty]
    [Required(ErrorMessage = "Lütfen bir metin girin.")]
    public string InputText { get; set; } = string.Empty;

    [BindProperty]
    public int CaesarKey { get; set; } = 3;

    [BindProperty]
    public int AffineA { get; set; } = 5;

    [BindProperty]
    public int AffineB { get; set; } = 8;

    [BindProperty]
    public string VigenereKey { get; set; } = string.Empty;

    public string? OutputText { get; set; }

    public void OnGet()
    {
    }

    public IActionResult OnPost()
    {
        bool isVigenereActive = SelectedAlgorithm == "Vigenere" && SelectedOperation != "Crack";
        if (!isVigenereActive)
        {
            ModelState.Remove(nameof(VigenereKey));
        }

        if (!ModelState.IsValid)
        {
            var errors = ModelState.Values
                .SelectMany(v => v.Errors)
                .Select(e => e.ErrorMessage);

            ModelState.AddModelError(string.Empty, string.Join(" | ", errors));
            return Page();
        }

        try
        {
            Console.WriteLine("im working 2");
            OutputText = (SelectedAlgorithm, SelectedOperation) switch
            {
                ("Caesar", "Encrypt") => _caesarService.Encryption(InputText, CaesarKey),
                ("Caesar", "Decrypt") => _caesarService.Decryption(InputText, CaesarKey),
                ("Caesar", "Crack") => _caesarService.Cracking(InputText),

                ("Affine", "Encrypt") => _affineService.Encryption(InputText, AffineA, AffineB),
                ("Affine", "Decrypt") => _affineService.Decryption(InputText, AffineA, AffineB),
                ("Affine", "Crack") => _affineService.Cracking(InputText),

                ("Vigenere", "Encrypt") => _vigenereService.Encryption(InputText, VigenereKey),
                ("Vigenere", "Decrypt") => _vigenereService.Decryption(InputText, VigenereKey),
                ("Vigenere", "Crack") => _vigenereService.Cracking(InputText),

                _ => throw new InvalidOperationException("Geçersiz algoritma veya işlem seçimi.")
            };

            if (string.IsNullOrEmpty(OutputText))
            {
                ModelState.AddModelError(string.Empty, "İşlem tamamlandı ancak boş çıktı döndü.");
            }
        }
        catch (ArgumentException ex)
        {
            ModelState.AddModelError(string.Empty, ex.Message);
        }
        catch (Exception ex)
        {
            ModelState.AddModelError(string.Empty, $"Beklenmeyen hata: {ex.Message}");
        }

        return Page();
    }
}