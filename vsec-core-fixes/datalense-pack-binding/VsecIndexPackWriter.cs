using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vsec.Apps.DataLense;

internal static class VsecIndexPackWriter
{
    private const int IndexPayloadBytes = 256 * 1024;
    private const string PaddingMarker = "# VSEC_DATALENSE_INDEX_PADDING\n";
    private const int ManifestBlockBytes = 2048;
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static void WriteSingleChunkCsvPack(string packDir, string sourceFileName, string csvText, string hardwareContextHex)
    {
        if (string.IsNullOrWhiteSpace(packDir))
            throw new InvalidOperationException("Target VSEC index pack path is empty.");
        if (PackExists(packDir))
            return;

        lock (Gate)
        {
            if (PackExists(packDir))
                return;

            string parent = Path.GetDirectoryName(Path.GetFullPath(packDir))
                ?? throw new InvalidOperationException("Target VSEC index pack has no parent directory.");
            Directory.CreateDirectory(parent);

            string tempDir = Path.Combine(parent, "." + Path.GetFileName(packDir) + ".materializing-" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteSingleChunkCsvPackToTemp(tempDir, PackIdOf(packDir), sourceFileName, csvText, hardwareContextHex);
                if (Directory.Exists(packDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                    return;
                }

                Directory.Move(tempDir, packDir);
            }
            catch
            {
                TryDeleteDirectory(tempDir);
                throw;
            }
        }
    }

    private static void WriteSingleChunkCsvPackToTemp(string packDir, string packId, string sourceFileName, string csvText, string hardwareContextHex)
    {
        Directory.CreateDirectory(Path.Combine(packDir, "chunks"));

        byte[] payload = BuildPaddedIndexPayload(csvText);
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
        byte[]? container = null;
        byte[]? manifestBytes = null;
        try
        {
            string plainSha = Sha256Hex(payload);
            container = VsecChunkCrypto.EncryptSinglePayload(payload, hardwareContext);
            string blobSha = Sha256Hex(container);
            string chunkFile = blobSha[..32] + ".blob";
            string relativePath = "chunks/" + chunkFile;
            File.WriteAllBytes(Path.Combine(packDir, "chunks", chunkFile), container);

            var manifest = new IndexPackManifest
            {
                Format = "vsec.media.chunkpack.v0.1",
                PackageKind = "vsec.media.v12-chunk-pack",
                SourceFileName = sourceFileName,
                OriginalBytes = Encoding.UTF8.GetByteCount(csvText),
                OriginalSha256 = Sha256Hex(Encoding.UTF8.GetBytes(csvText)),
                ChunkBytes = payload.Length,
                ChunkCount = 1,
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                HardwareContextSha256 = Sha256Hex(hardwareContext),
                RestoreMode = "single-materialized-index",
                // The final pack folder, not the temporary one: the reader refuses the pack from any other folder.
                PackId = packId,
                ObjectBlob = null,
                Chunks =
                [
                    new IndexChunkInfo
                    {
                        Index = 0,
                        RelativePath = relativePath,
                        PlainBytes = payload.Length,
                        PlainSha256 = plainSha,
                        BlobBytes = container.Length,
                        BlobSha256 = blobSha
                    }
                ]
            };

            // The manifest names the source and holds SHA-256 digests of the clear payload. In a readable file those
            // digests give away low-entropy fields to anyone with a copy of the store (EVIDENCE.md E38), so it is
            // written sealed under the pack's hardware context, as UTF-8 without a byte-order mark. The reader already
            // reads vsecmedia-manifest.blob.
            manifestBytes = PadManifest(JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions));
            File.WriteAllBytes(
                Path.Combine(packDir, "vsecmedia-manifest.blob"),
                VsecChunkCrypto.EncryptSinglePayload(manifestBytes, hardwareContext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(hardwareContext);
            if (container is not null)
                CryptographicOperations.ZeroMemory(container);
            if (manifestBytes is not null)
                CryptographicOperations.ZeroMemory(manifestBytes);
        }
    }

    /// <summary>
    /// Pads the manifest JSON with spaces, which JSON allows after the object, to a multiple of 2,048 bytes, so that
    /// the sealed manifest does not tell field types apart by length (EVIDENCE.md E39).
    /// </summary>
    private static byte[] PadManifest(byte[] json)
    {
        int length = Math.Max(ManifestBlockBytes, (json.Length + ManifestBlockBytes - 1) / ManifestBlockBytes * ManifestBlockBytes);
        if (length == json.Length)
            return json;
        byte[] padded = new byte[length];
        Buffer.BlockCopy(json, 0, padded, 0, json.Length);
        padded.AsSpan(json.Length).Fill((byte)' ');
        CryptographicOperations.ZeroMemory(json);
        return padded;
    }

    /// <summary>The id a pack is bound to: the name of its final folder (docs/REVIEW_REPAIRS_PROTOCOL.md, A6).</summary>
    internal static string PackIdOf(string packDir) =>
        Path.GetFileName(Path.GetFullPath(packDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));

    /// <summary>A pack exists with a sealed manifest, or with a readable one written by an earlier version.</summary>
    internal static bool PackExists(string packDir) =>
        File.Exists(Path.Combine(packDir, "vsecmedia-manifest.blob")) ||
        File.Exists(Path.Combine(packDir, "vsecmedia-manifest.json"));

    private static byte[] BuildPaddedIndexPayload(string csvText)
    {
        byte[] data = Encoding.UTF8.GetBytes(csvText);
        if (data.Length > IndexPayloadBytes)
        {
            CryptographicOperations.ZeroMemory(data);
            throw new InvalidOperationException("Materialized invoice-detail index exceeds 256KB.");
        }

        if (data.Length == IndexPayloadBytes)
            return data;

        byte[] marker = Encoding.UTF8.GetBytes(PaddingMarker);
        byte[] payload = new byte[IndexPayloadBytes];
        Buffer.BlockCopy(data, 0, payload, 0, data.Length);
        int offset = data.Length;
        if (offset + marker.Length <= payload.Length)
        {
            Buffer.BlockCopy(marker, 0, payload, offset, marker.Length);
            offset += marker.Length;
        }

        while (offset < payload.Length)
            payload[offset++] = (byte)'#';

        CryptographicOperations.ZeroMemory(data);
        CryptographicOperations.ZeroMemory(marker);
        return payload;
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private sealed class IndexPackManifest
    {
        [JsonPropertyName("format")]
        public string Format { get; set; } = "";

        [JsonPropertyName("package_kind")]
        public string PackageKind { get; set; } = "";

        [JsonPropertyName("source_file_name")]
        public string SourceFileName { get; set; } = "";

        [JsonPropertyName("original_bytes")]
        public long OriginalBytes { get; set; }

        [JsonPropertyName("original_sha256")]
        public string OriginalSha256 { get; set; } = "";

        [JsonPropertyName("chunk_bytes")]
        public int ChunkBytes { get; set; }

        [JsonPropertyName("chunk_count")]
        public int ChunkCount { get; set; }

        [JsonPropertyName("created_utc")]
        public string CreatedUtc { get; set; } = "";

        [JsonPropertyName("hardware_context_sha256")]
        public string HardwareContextSha256 { get; set; } = "";

        [JsonPropertyName("restore_mode")]
        public string RestoreMode { get; set; } = "";

        [JsonPropertyName("pack_id")]
        public string PackId { get; set; } = "";

        [JsonPropertyName("object_blob")]
        public string? ObjectBlob { get; set; }

        [JsonPropertyName("chunks")]
        public List<IndexChunkInfo> Chunks { get; set; } = [];
    }

    private sealed class IndexChunkInfo
    {
        [JsonPropertyName("index")]
        public int Index { get; set; }

        [JsonPropertyName("relative_path")]
        public string RelativePath { get; set; } = "";

        [JsonPropertyName("plain_bytes")]
        public int PlainBytes { get; set; }

        [JsonPropertyName("plain_sha256")]
        public string PlainSha256 { get; set; } = "";

        [JsonPropertyName("blob_bytes")]
        public int BlobBytes { get; set; }

        [JsonPropertyName("blob_sha256")]
        public string BlobSha256 { get; set; } = "";
    }
}
