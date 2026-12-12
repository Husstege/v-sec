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
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static bool Exists(string name)
    {
        lock (Gate)
        {
            return File.Exists(ManifestPath(name)) || File.Exists(LegacyPath(name));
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
        string manifestPath = ManifestPath(name);
        if (File.Exists(manifestPath))
        {
            MutableManifest? manifest = JsonSerializer.Deserialize<MutableManifest>(File.ReadAllText(manifestPath, Encoding.UTF8));
            if (manifest is null || manifest.Chunks.Count != 1)
                throw new InvalidOperationException("Mutable VSEC manifest is invalid: " + manifestPath);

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

    private static void WriteAllTextNoLock(string name, string text)
    {
        Directory.CreateDirectory(ChunksDir(name));

        byte[] payload = BuildPaddedPayload(text);
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(DataLenseLabPacks.LabHardwareContextHex);
        byte[]? container = null;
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

            string manifestJson = JsonSerializer.Serialize(manifest, JsonOptions);
            File.WriteAllText(ManifestPath(name) + ".tmp", manifestJson, Encoding.UTF8);
            File.Copy(ManifestPath(name) + ".tmp", ManifestPath(name), overwrite: true);
            File.Delete(ManifestPath(name) + ".tmp");
            RemoveOldChunks(name, chunkName);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(hardwareContext);
            if (container is not null)
                CryptographicOperations.ZeroMemory(container);
        }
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
