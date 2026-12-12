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
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static void WriteSingleChunkCsvPack(string packDir, string sourceFileName, string csvText, string hardwareContextHex)
    {
        if (string.IsNullOrWhiteSpace(packDir))
            throw new InvalidOperationException("Target VSEC index pack path is empty.");
        if (File.Exists(Path.Combine(packDir, "vsecmedia-manifest.json")))
            return;

        lock (Gate)
        {
            if (File.Exists(Path.Combine(packDir, "vsecmedia-manifest.json")))
                return;

            string parent = Path.GetDirectoryName(Path.GetFullPath(packDir))
                ?? throw new InvalidOperationException("Target VSEC index pack has no parent directory.");
            Directory.CreateDirectory(parent);

            string tempDir = Path.Combine(parent, "." + Path.GetFileName(packDir) + ".materializing-" + Guid.NewGuid().ToString("N"));
            try
            {
                WriteSingleChunkCsvPackToTemp(tempDir, sourceFileName, csvText, hardwareContextHex);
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

    private static void WriteSingleChunkCsvPackToTemp(string packDir, string sourceFileName, string csvText, string hardwareContextHex)
    {
        Directory.CreateDirectory(Path.Combine(packDir, "chunks"));

        byte[] payload = BuildPaddedIndexPayload(csvText);
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
        byte[]? container = null;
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

            File.WriteAllText(
                Path.Combine(packDir, "vsecmedia-manifest.json"),
                JsonSerializer.Serialize(manifest, JsonOptions),
                Encoding.UTF8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(hardwareContext);
            if (container is not null)
                CryptographicOperations.ZeroMemory(container);
        }
    }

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
