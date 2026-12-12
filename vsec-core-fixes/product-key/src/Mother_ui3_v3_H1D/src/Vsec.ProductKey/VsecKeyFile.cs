using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Vsec.ProductKey;

/// <summary>
/// start\vsec-keys.json (docs/PRODUCT_KEY_PATCH_PROTOCOL.md): a runtime key (32 bytes) and a storage context (28 bytes),
/// each wrapped per registered FIDO2 key under its own key-encryption key, both derived from ONE prf output of that key.
/// The same format as experiments/product_key/keys.py.
/// </summary>
public static class VsecKeyFile
{
    public const string Version = "vsec-keys/v1";
    public const string FileName = "vsec-keys.json";

    public enum Purpose { Runtime, Storage }

    public sealed record Entry(string Label, byte[] CredentialId, byte[] Salt);

    public sealed class Document
    {
        public required byte[] StoreId { get; init; }
        public required IReadOnlyList<(Entry Entry, JsonElement Json)> Keys { get; init; }
    }

    public static Document Parse(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        if (root.GetProperty("version").GetString() != Version)
            throw new InvalidDataException("vsec-keys.json: unknown version");
        var keys = new List<(Entry, JsonElement)>();
        foreach (JsonElement k in root.GetProperty("keys").EnumerateArray())
        {
            keys.Add((new Entry(k.GetProperty("label").GetString() ?? "", Convert.FromHexString(k.GetProperty("credential_id").GetString()!),
                                Convert.FromHexString(k.GetProperty("salt").GetString()!)), k.Clone()));
        }
        return new Document { StoreId = Convert.FromHexString(root.GetProperty("store_id").GetString()!), Keys = keys };
    }

    public static byte[] Kek(byte[] prfOutput, byte[] storeId, Purpose purpose)
    {
        if (prfOutput.Length != 32)
            throw new CryptographicException("prf output must be 32 bytes");
        byte[] info = Encoding.ASCII.GetBytes(purpose == Purpose.Runtime ? "vsec-runtime-kek/v1" : "vsec-datalense-context-kek/v1");
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, prfOutput, 32, storeId, info);
    }

    /// <summary>The secret for this purpose, or null when the credential is not registered or the prf output is wrong.</summary>
    public static byte[]? Unwrap(Document doc, byte[] credentialId, byte[] prfOutput, Purpose purpose)
    {
        foreach (var (entry, json) in doc.Keys)
        {
            if (!CryptographicOperations.FixedTimeEquals(entry.CredentialId, credentialId))
                continue;
            JsonElement slot = json.GetProperty(purpose == Purpose.Runtime ? "runtime" : "storage");
            byte[] nonce = Convert.FromHexString(slot.GetProperty("nonce").GetString()!);
            byte[] wrapped = Convert.FromHexString(slot.GetProperty("wrapped").GetString()!);
            if (wrapped.Length < 16)
                return null;
            int expected = purpose == Purpose.Runtime ? 32 : 28;
            byte[] plain = new byte[wrapped.Length - 16];
            byte[] kek = Kek(prfOutput, doc.StoreId, purpose);
            try
            {
                using var aes = new AesGcm(kek, 16);
                aes.Decrypt(nonce, wrapped[..^16], wrapped[^16..], plain, Concat(doc.StoreId, credentialId));
            }
            catch (CryptographicException)
            {
                CryptographicOperations.ZeroMemory(plain);
                return null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kek);
            }
            if (plain.Length != expected)
            {
                CryptographicOperations.ZeroMemory(plain);
                return null;
            }
            return plain;
        }
        return null;
    }

    /// <summary>One registered key, with the prf output for its salt, asked while that key was plugged in.</summary>
    public sealed record Enrolled(string Label, byte[] CredentialId, byte[] Salt, byte[] PrfOutput);

    /// <summary>The key file for these secrets and keys (the provisioner). The prf outputs are not written.</summary>
    public static string Write(byte[] runtimeKey, byte[] storageContext, IReadOnlyList<Enrolled> keys, byte[]? storeId = null)
    {
        if (runtimeKey.Length != 32 || storageContext.Length != 28)
            throw new ArgumentException("runtime key 32 bytes, storage context 28 bytes");
        if (keys.Count == 0)
            throw new ArgumentException("at least one key");
        storeId ??= RandomNumberGenerator.GetBytes(16);
        var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            w.WriteStartObject();
            w.WriteString("version", Version);
            w.WriteString("store_id", Hex(storeId));
            w.WriteStartArray("keys");
            foreach (Enrolled k in keys)
            {
                w.WriteStartObject();
                w.WriteString("label", k.Label);
                w.WriteString("credential_id", Hex(k.CredentialId));
                w.WriteString("salt", Hex(k.Salt));
                foreach (var (purpose, secret) in new[] { (Purpose.Runtime, runtimeKey), (Purpose.Storage, storageContext) })
                {
                    byte[] nonce = RandomNumberGenerator.GetBytes(12);
                    byte[] wrapped = new byte[secret.Length + 16];
                    byte[] kek = Kek(k.PrfOutput, storeId, purpose);
                    try
                    {
                        using var aes = new AesGcm(kek, 16);
                        aes.Encrypt(nonce, secret, wrapped.AsSpan(0, secret.Length), wrapped.AsSpan(secret.Length), Concat(storeId, k.CredentialId));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(kek);
                    }
                    w.WriteStartObject(purpose == Purpose.Runtime ? "runtime" : "storage");
                    w.WriteString("nonce", Hex(nonce));
                    w.WriteString("wrapped", Hex(wrapped));
                    w.WriteEndObject();
                }
                w.WriteEndObject();
            }
            w.WriteEndArray();
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(buffer.ToArray()) + "\n";
    }

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    private static byte[] Concat(byte[] a, byte[] b)
    {
        byte[] r = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, r, 0, a.Length);
        Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
        return r;
    }
}
