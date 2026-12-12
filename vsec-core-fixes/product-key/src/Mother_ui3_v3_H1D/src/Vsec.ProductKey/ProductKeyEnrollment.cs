using System.Security.Cryptography;

namespace Vsec.ProductKey;

/// <summary>Registers a key and asks it for one prf output (the provisioner).</summary>
public interface IKeyRegistrar
{
    VsecWebAuthn.Registration Register(string label, IReadOnlyList<byte[]> exclude);
    VsecWebAuthn.PrfResult Prf(byte[] credentialId, byte[] salt);
}

public sealed class WindowsKeyRegistrar : IKeyRegistrar
{
    public VsecWebAuthn.Registration Register(string label, IReadOnlyList<byte[]> exclude) =>
        VsecWebAuthn.Register(label, exclude, VsecWebAuthn.ForegroundWindow());

    public VsecWebAuthn.PrfResult Prf(byte[] credentialId, byte[] salt) =>
        VsecWebAuthn.Prf(new[] { (credentialId, salt) }, VsecWebAuthn.ForegroundWindow());
}

/// <summary>
/// Provisioning (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, design 1 and 2): two independent random secrets, the runtime key
/// (32 bytes) and the storage context (28 bytes); each key is registered and asked for its prf output while it is
/// plugged in (registering a later key excludes the earlier ones, so the same key cannot be registered twice).
/// The caller uses the secrets to write runtime.blob and the packs, writes KeyFileJson to start\vsec-keys.json,
/// and disposes the result.
/// </summary>
public sealed class ProductKeyEnrollment : IDisposable
{
    public byte[] RuntimeKey { get; } = RandomNumberGenerator.GetBytes(32);
    public byte[] StorageContext { get; } = RandomNumberGenerator.GetBytes(28);
    public string KeyFileJson { get; private set; } = "";
    public List<(string Label, VsecWebAuthn.Registration Registration, byte Flags, uint Counter)> Keys { get; } = new();

    public static ProductKeyEnrollment Enroll(IReadOnlyList<string> labels, IKeyRegistrar registrar, Action<string>? progress)
    {
        if (labels.Count == 0)
            throw new ArgumentException("at least one key");
        var result = new ProductKeyEnrollment();
        var enrolled = new List<VsecKeyFile.Enrolled>();
        try
        {
            foreach (string label in labels)
            {
                progress?.Invoke($"[Keys] Steek sleutel {label} in (de andere eruit). Windows vraagt om PIN en aanraking.");
                var registration = registrar.Register(label, enrolled.Select(e => e.CredentialId).ToList());
                // The registration signals are recorded, not decisive: the prf request below must return 32 bytes
                // (first hardware attempt 20261211T085118Z-ae4c42ba stopped here on bPrfEnabled alone).
                byte[] salt = RandomNumberGenerator.GetBytes(32);
                progress?.Invoke($"[Keys] Sleutel {label}: nog één keer PIN en aanraking, voor het geheim van deze sleutel.");
                var prf = registrar.Prf(registration.CredentialId, salt);
                if (!CryptographicOperations.FixedTimeEquals(prf.CredentialId, registration.CredentialId))
                    throw new ProductKeyException($"Sleutel {label}: het antwoord kwam van een andere sleutel.");
                if ((prf.Flags & VsecWebAuthn.FlagUserVerified) == 0 || prf.Output.Length != 32)
                    throw new ProductKeyException($"Sleutel {label}: geen geldig prf-antwoord met PIN.");
                enrolled.Add(new VsecKeyFile.Enrolled(label, registration.CredentialId, salt, prf.Output));
                result.Keys.Add((label, registration, prf.Flags, prf.Counter));
            }
            result.KeyFileJson = VsecKeyFile.Write(result.RuntimeKey, result.StorageContext, enrolled);
            return result;
        }
        catch
        {
            result.Dispose();
            throw;
        }
        finally
        {
            foreach (var e in enrolled) CryptographicOperations.ZeroMemory(e.PrfOutput);
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(RuntimeKey);
        CryptographicOperations.ZeroMemory(StorageContext);
    }
}
