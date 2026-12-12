using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vsec.Bootstrapper
{
    // RuntimeBlobReader — leest en decrypteert runtime.blob.
    //
    // Formaat:
    //   [Header 32 bytes plain]
    //     magic    : "VSECRUNT" (8 bytes ASCII)
    //     version  : uint32 LE (4 bytes, =1)
    //     reserved : 4 bytes zero
    //     nonce    : 12 bytes random (offset 16)
    //     reserved : 4 bytes zero
    //   [Ciphertext — variable, AES-256-GCM encrypted]
    //     Plaintext: uint32_LE manifest_len || manifest_bytes (UTF-8 JSON) || zip_bytes
    //   [Tag — 16 bytes]
    //
    // Header layout:
    //   offset 0..7   = magic "VSECRUNT"
    //   offset 8..11  = version uint32 LE
    //   offset 12..15 = reserved
    //   offset 16..27 = nonce (12 bytes)
    //   offset 28..31 = reserved
    //
    // HKDF-Expand(hardware_context_28bytes, info="VSEC_RUNTIME_PAYLOAD_V2", L=32) = runtime_key
    // Geen Vsec.Runtime.Core dependency — alleen System.Security.Cryptography.

    internal static class RuntimeBlobReader
    {
        internal static readonly byte[] Magic = Encoding.ASCII.GetBytes("VSECRUNT");
        internal const uint SupportedVersion = 1;
        internal const int HeaderSize = 32;
        internal const int NonceOffset = 16; // offset 16: na magic(8)+version(4)+reserved(4)
        internal const int NonceSize = 12;
        internal const int TagSize = 16;
        private const string HkdfInfo = "VSEC_RUNTIME_PAYLOAD_V2";

        internal sealed record DecryptResult(
            RuntimeManifest Manifest,
            byte[] ZipBytes,
            string PayloadZipSha256);

        internal static DecryptResult Decrypt(string blobPath, byte[] hardwareContext28)
        {
            byte[] blobBytes = File.ReadAllBytes(blobPath);

            if (blobBytes.Length < HeaderSize + TagSize)
                throw new RuntimeBlobException("runtime.blob te klein voor header + tag.");

            for (int i = 0; i < 8; i++)
                if (blobBytes[i] != Magic[i])
                    throw new RuntimeBlobException("runtime.blob: ongeldige magic-bytes.");

            uint version = BinaryPrimitives.ReadUInt32LittleEndian(blobBytes.AsSpan(8, 4));
            if (version != SupportedVersion)
                throw new RuntimeBlobException(
                    $"runtime.blob versie {version} niet ondersteund (verwacht {SupportedVersion}).");

            byte[] nonce = blobBytes[NonceOffset..(NonceOffset + NonceSize)];
            byte[] ciphertextWithTag = blobBytes[HeaderSize..];

            if (ciphertextWithTag.Length < TagSize)
                throw new RuntimeBlobException("runtime.blob: geen ruimte voor tag.");

            byte[] runtimeKey = DeriveRuntimeKey(hardwareContext28);

            byte[] plaintext;
            try
            {
                int ciphertextLen = ciphertextWithTag.Length - TagSize;
                byte[] ciphertext = ciphertextWithTag[..ciphertextLen];
                byte[] tag        = ciphertextWithTag[ciphertextLen..];

                plaintext = new byte[ciphertextLen];

                using var aes = new AesGcm(runtimeKey, TagSize);
                aes.Decrypt(nonce, ciphertext, tag, plaintext);
            }
            catch (CryptographicException ex)
            {
                throw new RuntimeBlobException(
                    "runtime.blob: AEAD-decryptie faalde. Verkeerde hardware of gecorrumpeerde blob. " + ex.Message);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(runtimeKey);
            }

            if (plaintext.Length < 4)
                throw new RuntimeBlobException("runtime.blob: plaintext te klein voor manifest_len.");

            uint manifestLen = BinaryPrimitives.ReadUInt32LittleEndian(plaintext.AsSpan(0, 4));
            if (4 + manifestLen > plaintext.Length)
                throw new RuntimeBlobException("runtime.blob: manifest_len overschrijdt plaintext.");

            byte[] manifestBytes = plaintext[4..(4 + (int)manifestLen)];
            byte[] zipBytes      = plaintext[(4 + (int)manifestLen)..];

            RuntimeManifest manifest;
            try
            {
#pragma warning disable IL2026
                manifest = JsonSerializer.Deserialize<RuntimeManifest>(
                    manifestBytes,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                    ?? throw new RuntimeBlobException("runtime.blob: manifest is null na deserialize.");
#pragma warning restore IL2026
            }
            catch (JsonException ex)
            {
                throw new RuntimeBlobException("runtime.blob: manifest JSON ongeldig. " + ex.Message);
            }

            byte[] actualHash = SHA256.HashData(zipBytes);
            string actualHex  = Convert.ToHexString(actualHash).ToLowerInvariant();

            if (!string.Equals(actualHex, manifest.PayloadZipSha256,
                    StringComparison.OrdinalIgnoreCase))
                throw new RuntimeBlobException(
                    $"runtime.blob: payload_zip_sha256 mismatch. " +
                    $"Verwacht: {manifest.PayloadZipSha256}, Actueel: {actualHex}");

            if (manifest.ManifestVersion != 1)
                throw new RuntimeBlobException(
                    $"runtime.blob: manifest_version {manifest.ManifestVersion} niet ondersteund.");

            return new DecryptResult(manifest, zipBytes, actualHex);
        }

        private static byte[] DeriveRuntimeKey(byte[] hardwareContext28)
        {
            if (hardwareContext28.Length != 28)
                throw new InvalidOperationException(
                    $"FAIL_CLOSED: hardware_context moet 28 bytes zijn, got {hardwareContext28.Length}");

            byte[] info = Encoding.UTF8.GetBytes(HkdfInfo);

            return HKDF.DeriveKey(
                hashAlgorithmName: HashAlgorithmName.SHA256,
                ikm:               hardwareContext28,
                outputLength:      32,
                salt:              Array.Empty<byte>(),
                info:              info);
        }

        internal static byte[] DeriveRuntimeKeyInternal(byte[] hardwareContext28)
            => DeriveRuntimeKey(hardwareContext28);
    }

    internal sealed class RuntimeBlobException : Exception
    {
        internal RuntimeBlobException(string message) : base(message) { }
    }

    // JSON manifest-model — JsonPropertyName attributen mappen snake_case JSON
    // naar PascalCase properties. RuntimeBlobBuilder schrijft snake_case via anonymous object.
    internal sealed class RuntimeManifest
    {
        [JsonPropertyName("manifest_version")]
        public int ManifestVersion { get; set; }

        [JsonPropertyName("runtime_version")]
        public string RuntimeVersion { get; set; } = string.Empty;

        [JsonPropertyName("payload_zip_sha256")]
        public string PayloadZipSha256 { get; set; } = string.Empty;

        [JsonPropertyName("payload_zip_length")]
        public long PayloadZipLength { get; set; }

        [JsonPropertyName("per_file_sha256")]
        public Dictionary<string, string> PerFileSha256 { get; set; } = new();

        [JsonPropertyName("created_by_mother_build")]
        public string CreatedByMotherBuild { get; set; } = string.Empty;

        [JsonPropertyName("minimum_bootstrapper_version")]
        public string MinimumBootstrapperVersion { get; set; } = "1.0.0";

        [JsonPropertyName("created_at_utc")]
        public string CreatedAtUtc { get; set; } = string.Empty;
    }
}
