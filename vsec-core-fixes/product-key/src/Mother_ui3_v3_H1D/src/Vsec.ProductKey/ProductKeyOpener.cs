using System.Security.Cryptography;

namespace Vsec.ProductKey;

/// <summary>Asks a registered key once (any of them) for its prf output.</summary>
public interface IPrfSource
{
    VsecWebAuthn.PrfResult Evaluate(IReadOnlyList<(byte[] CredentialId, byte[] Salt)> allowed);
}

/// <summary>The real key, through Windows' WebAuthn dialog (PIN and touch).</summary>
public sealed class WindowsPrfSource : IPrfSource
{
    public VsecWebAuthn.PrfResult Evaluate(IReadOnlyList<(byte[] CredentialId, byte[] Salt)> allowed) =>
        VsecWebAuthn.Prf(allowed, VsecWebAuthn.ForegroundWindow());
}

public sealed class ProductKeyException : Exception
{
    public ProductKeyException(string message) : base(message) { }
}

/// <summary>What one key request opened. Dispose wipes the secrets.</summary>
public sealed class OpenedKeys : IDisposable
{
    public byte[]? RuntimeKey { get; internal set; }
    public byte[]? StorageContext { get; internal set; }
    public string Label { get; internal set; } = "";
    public byte Flags { get; internal set; }
    public uint Counter { get; internal set; }

    public void Dispose()
    {
        if (RuntimeKey is not null) CryptographicOperations.ZeroMemory(RuntimeKey);
        if (StorageContext is not null) CryptographicOperations.ZeroMemory(StorageContext);
        RuntimeKey = null;
        StorageContext = null;
    }
}

/// <summary>
/// The starter's key step (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, design 2 and 3): one prf request to any registered key,
/// then only the secrets this start needs are unwrapped. Nothing here writes a secret anywhere.
/// </summary>
public static class ProductKeyOpener
{
    public static OpenedKeys Open(string keyFileJson, IPrfSource source, bool runtime, bool storage)
    {
        if (!runtime && !storage)
            throw new ArgumentException("nothing to open");
        VsecKeyFile.Document doc = VsecKeyFile.Parse(keyFileJson);
        var allowed = doc.Keys.Select(k => (k.Entry.CredentialId, k.Entry.Salt)).ToList();
        VsecWebAuthn.PrfResult result = source.Evaluate(allowed);
        var opened = new OpenedKeys();
        try
        {
            if ((result.Flags & VsecWebAuthn.FlagUserPresent) == 0 || (result.Flags & VsecWebAuthn.FlagUserVerified) == 0)
                throw new ProductKeyException("De sleutel bevestigde geen PIN en aanraking.");
            var match = doc.Keys.FirstOrDefault(k => CryptographicOperations.FixedTimeEquals(k.Entry.CredentialId, result.CredentialId));
            if (match.Entry is null)
                throw new ProductKeyException("Deze sleutel is niet voor deze stick geregistreerd.");
            opened.Label = match.Entry.Label;
            opened.Flags = result.Flags;
            opened.Counter = result.Counter;
            if (runtime)
                opened.RuntimeKey = VsecKeyFile.Unwrap(doc, result.CredentialId, result.Output, VsecKeyFile.Purpose.Runtime)
                    ?? throw new ProductKeyException("De runtimesleutel opent niet met deze sleutel.");
            if (storage)
                opened.StorageContext = VsecKeyFile.Unwrap(doc, result.CredentialId, result.Output, VsecKeyFile.Purpose.Storage)
                    ?? throw new ProductKeyException("De opslag opent niet met deze sleutel.");
            return opened;
        }
        catch
        {
            opened.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(result.Output);
        }
    }
}
