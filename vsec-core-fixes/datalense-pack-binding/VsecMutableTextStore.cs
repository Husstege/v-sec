using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Vsec.Apps.DataLense;

internal static class VsecMutableTextStore
{
    private const int MinimumPayloadBytes = 262_144;
    private const string PaddingMarker = "\n# VSEC_DATALENSE_MUTABLE_PADDING\n";
    private const int ManifestBlockBytes = 2048;
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static bool Exists(string name)
    {
        lock (Gate)
        {
            return File.Exists(SealedManifestPath(name)) || File.Exists(ManifestPath(name)) || File.Exists(LegacyPath(name));
        }
    }

    public static IReadOnlyList<string> ReadLines(string name)
    {
        string text = ReadAllText(name);
        if (text.Length == 0)
            return [];

        return text
            .Split(["\r\n", "\n"], StringSplitOptions.None)
            .Where(line => !string.IsNullOrWhiteSpace(line))
            .ToList();
    }

    public static string ReadAllText(string name)
    {
        lock (Gate)
        {
            return ReadAllTextNoLock(name);
        }
    }

    public static void AppendLine(string name, string line)
    {
        lock (Gate)
        {
            string existing = ReadAllTextNoLock(name);
            string updated = existing.Length == 0
                ? line + Environment.NewLine
                : existing.TrimEnd('\r', '\n') + Environment.NewLine + line + Environment.NewLine;
            WriteAllTextNoLock(name, updated);
        }
    }

    public static void WriteAllText(string name, string text)
    {
        lock (Gate)
        {
            WriteAllTextNoLock(name, text);
        }
    }

    private static string ReadAllTextNoLock(string name)
    {
        string manifestPath = File.Exists(SealedManifestPath(name)) ? SealedManifestPath(name) : ManifestPath(name);
        if (File.Exists(manifestPath))
        {
            if (!manifestPath.EndsWith(".blob", StringComparison.Ordinal)
                && Environment.GetEnvironmentVariable("VSEC_DATALENSE_REQUIRE_SEALED") == "1")
                throw new InvalidOperationException("Readable mutable manifest refused; a sealed manifest is required: " + manifestPath);
            MutableManifest? manifest = ReadManifestNoLock(manifestPath);
            if (manifest is null || manifest.Chunks.Count != 1)
                throw new InvalidOperationException("Mutable VSEC manifest is invalid: " + manifestPath);
            // A6: the manifest must belong to the store that is read, so that store folders cannot be swapped.
            if (!string.Equals(manifest.SourceFileName, name + ".mutable", StringComparison.Ordinal))
                throw new InvalidOperationException("Mutable VSEC manifest belongs to " + manifest.SourceFileName + ", read as " + name + ".");

            MutableChunkInfo chunk = manifest.Chunks[0];
            string chunkPath = Path.Combine(PackDir(name), chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
            byte[] container = File.ReadAllBytes(chunkPath);
            byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(DataLenseLabPacks.LabHardwareContextHex);
            byte[]? payload = null;
            try
            {
                payload = VsecChunkCrypto.DecryptSinglePayload(container, chunk.BlobSha256, chunk.PlainSha256, hardwareContext);
                string text = Encoding.UTF8.GetString(payload);
                int paddingIndex = text.IndexOf(PaddingMarker, StringComparison.Ordinal);
                return paddingIndex >= 0 ? text[..paddingIndex] : text;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(container);
                CryptographicOperations.ZeroMemory(hardwareContext);
                if (payload is not null)
                    CryptographicOperations.ZeroMemory(payload);
            }
        }

        string legacyPath = LegacyPath(name);
        return File.Exists(legacyPath) ? File.ReadAllText(legacyPath, Encoding.UTF8) : string.Empty;
    }

    /// <summary>Reads a sealed manifest, or a readable one written by an earlier version.</summary>
    private static MutableManifest? ReadManifestNoLock(string manifestPath)
    {
        if (!manifestPath.EndsWith(".blob", StringComparison.Ordinal))
            return JsonSerializer.Deserialize<MutableManifest>(File.ReadAllText(manifestPath, Encoding.UTF8));

        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(DataLenseLabPacks.LabHardwareContextHex);
        byte[]? json = null;
        try
        {
            json = VsecChunkCrypto.DecryptSinglePayload(File.ReadAllBytes(manifestPath), hardwareContext);
            return JsonSerializer.Deserialize<MutableManifest>(json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hardwareContext);
            if (json is not null)
                CryptographicOperations.ZeroMemory(json);
        }
    }

    private static void WriteAllTextNoLock(string name, string text)
    {
        Directory.CreateDirectory(ChunksDir(name));

        byte[] payload = BuildPaddedPayload(text);
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(DataLenseLabPacks.LabHardwareContextHex);
        byte[]? container = null;
        byte[]? manifestBytes = null;
        try
        {
            string plainSha = Sha256Hex(payload);
            container = VsecChunkCrypto.EncryptSinglePayload(payload, hardwareContext);
            string blobSha = Sha256Hex(container);
            string chunkName = blobSha[..32] + ".blob";
            string relativePath = "chunks/" + chunkName;
            string chunkPath = Path.Combine(ChunksDir(name), chunkName);
            File.WriteAllBytes(chunkPath, container);

            var manifest = new MutableManifest
            {
                Format = "vsec.datalense.mutable.v0.1",
                PackageKind = "vsec.media.v12-chunk-pack",
                SourceFileName = name + ".mutable",
                OriginalBytes = Encoding.UTF8.GetByteCount(text),
                OriginalSha256 = Sha256Hex(Encoding.UTF8.GetBytes(text)),
                ChunkBytes = payload.Length,
                ChunkCount = 1,
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                HardwareContextSha256 = Sha256Hex(hardwareContext),
                RestoreMode = "single-mutable-log",
                Chunks =
                [
                    new MutableChunkInfo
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

            // The manifest names the store and holds its exact length and SHA-256 digests of the clear text. In a
            // readable file that shows how much was logged and when it changed, and confirms guessed content
            // (EVIDENCE.md E38, E39), so it is written sealed under the store's hardware context, as UTF-8 without a
            // byte-order mark. A readable manifest of an earlier version is removed once the sealed one is in place.
            manifestBytes = PadManifest(JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions));
            string sealedPath = SealedManifestPath(name);
            File.WriteAllBytes(sealedPath + ".tmp", VsecChunkCrypto.EncryptSinglePayload(manifestBytes, hardwareContext));
            File.Copy(sealedPath + ".tmp", sealedPath, overwrite: true);
            File.Delete(sealedPath + ".tmp");
            if (File.Exists(ManifestPath(name)))
                File.Delete(ManifestPath(name));
            RemoveOldChunks(name, chunkName);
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
    /// the sealed manifest does not tell stores or their sizes apart by length (EVIDENCE.md E40).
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

    private static byte[] BuildPaddedPayload(string text)
    {
        byte[] data = Encoding.UTF8.GetBytes(text);
        if (data.Length >= MinimumPayloadBytes)
            return data;

        string marker = PaddingMarker;
        int remaining = MinimumPayloadBytes - data.Length - Encoding.UTF8.GetByteCount(marker);
        if (remaining < 0)
            return data;

        string padding = new('0', remaining);
        byte[] payload = Encoding.UTF8.GetBytes(text + marker + padding);
        CryptographicOperations.ZeroMemory(data);
        return payload;
    }

    private static void RemoveOldChunks(string name, string keepFileName)
    {
        foreach (string path in Directory.EnumerateFiles(ChunksDir(name), "*.blob"))
        {
            if (string.Equals(Path.GetFileName(path), keepFileName, StringComparison.OrdinalIgnoreCase))
                continue;

            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
                // Leaving an old encrypted blob behind is safe; a later write can clean it up.
            }
        }
    }

    private static string PackDir(string name) => Path.Combine(DataLenseLabPacks.LabRoot, "vsec_mutable_" + name);

    private static string ChunksDir(string name) => Path.Combine(PackDir(name), "chunks");

    private static string ManifestPath(string name) => Path.Combine(PackDir(name), "vsecmedia-manifest.json");

    private static string SealedManifestPath(string name) => Path.Combine(PackDir(name), "vsecmedia-manifest.blob");

    private static string LegacyPath(string name) => Path.Combine(DataLenseLabPacks.LabRoot, name + ".jsonl");

    private static string Sha256Hex(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    private sealed class MutableManifest
    {
        public string Format { get; set; } = "";
        public string PackageKind { get; set; } = "";
        public string SourceFileName { get; set; } = "";
        public long OriginalBytes { get; set; }
        public string OriginalSha256 { get; set; } = "";
        public int ChunkBytes { get; set; }
        public int ChunkCount { get; set; }
        public string CreatedUtc { get; set; } = "";
        public string HardwareContextSha256 { get; set; } = "";
        public string RestoreMode { get; set; } = "";
        public List<MutableChunkInfo> Chunks { get; set; } = [];
    }

    private sealed class MutableChunkInfo
    {
        public int Index { get; set; }
        public string RelativePath { get; set; } = "";
        public int PlainBytes { get; set; }
        public string PlainSha256 { get; set; } = "";
        public int BlobBytes { get; set; }
        public string BlobSha256 { get; set; } = "";
    }
}
