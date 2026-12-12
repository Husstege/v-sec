using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vsec.Apps.DataLense;

internal sealed record VsecIndexLookup(
    IReadOnlyDictionary<string, string> Fields,
    long BlobBytes,
    long PayloadDataBytes,
    long ElapsedMicroseconds);

internal sealed record VsecIndexTableLookup(
    IReadOnlyList<IReadOnlyDictionary<string, string>> Rows,
    long BlobBytes,
    long PayloadDataBytes,
    long ElapsedMicroseconds);

internal sealed record VsecPayloadLookup(
    byte[] Payload,
    long BlobBytes,
    long PayloadDataBytes,
    long ElapsedMicroseconds);

internal sealed class VsecIndexPackReader
{
    private static readonly JsonSerializerOptions JsonOptions = new();

    public VsecIndexLookup LookupCsvKey(string packDir, string key, string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText => LookupCsvRow(dataText, key));
    }

    public VsecIndexLookup LookupCsvFields(string packDir, IReadOnlyDictionary<string, string> keyFields, string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText => LookupCsvRow(dataText, keyFields));
    }

    public VsecIndexLookup LookupCsvFieldsOrEmpty(
        string packDir,
        IReadOnlyDictionary<string, string> keyFields,
        IReadOnlyDictionary<string, string> emptyFields,
        string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText =>
        {
            try
            {
                return LookupCsvRow(dataText, keyFields);
            }
            catch (InvalidOperationException ex) when (ex.Message.StartsWith("Index composite key not found", StringComparison.Ordinal))
            {
                return emptyFields;
            }
        });
    }

    public VsecIndexLookup SumCsvColumn(string packDir, string columnName, string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText =>
        {
            using var reader = new StringReader(dataText);
            string? headerLine = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(headerLine))
                throw new InvalidOperationException("Index has no header.");

            string[] header = SplitCsvLine(headerLine);
            int columnIndex = Array.FindIndex(header, value => string.Equals(value, columnName, StringComparison.OrdinalIgnoreCase));
            if (columnIndex < 0)
                throw new InvalidOperationException("Index column not found: " + columnName);

            long total = 0;
            int rows = 0;
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                if (columnIndex >= fields.Length)
                    continue;

                if (long.TryParse(fields[columnIndex], NumberStyles.Integer, CultureInfo.InvariantCulture, out long value))
                {
                    total += value;
                    rows++;
                }
            }

            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["sum_" + columnName] = total.ToString(CultureInfo.InvariantCulture),
                ["bucket_count"] = rows.ToString(CultureInfo.InvariantCulture)
            };
        });
    }

    public VsecIndexLookup SumCsvColumnWhere(
        string packDir,
        string columnName,
        IReadOnlyDictionary<string, string> keyFields,
        string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText =>
        {
            using var reader = new StringReader(dataText);
            string? headerLine = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(headerLine))
                throw new InvalidOperationException("Index has no header.");

            string[] header = SplitCsvLine(headerLine);
            var indexes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < header.Length; i++)
                indexes[header[i]] = i;

            if (!indexes.TryGetValue(columnName, out int sumIndex))
                throw new InvalidOperationException("Index column not found: " + columnName);
            foreach (string key in keyFields.Keys)
            {
                if (!indexes.ContainsKey(key))
                    throw new InvalidOperationException("Index column not found: " + key);
            }

            long total = 0;
            int rows = 0;
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                bool match = true;
                foreach ((string key, string expected) in keyFields)
                {
                    int index = indexes[key];
                    if (index >= fields.Length || !string.Equals(fields[index], expected, StringComparison.OrdinalIgnoreCase))
                    {
                        match = false;
                        break;
                    }
                }

                if (!match || sumIndex >= fields.Length)
                    continue;

                if (long.TryParse(fields[sumIndex], NumberStyles.Integer, CultureInfo.InvariantCulture, out long value))
                {
                    total += value;
                    rows++;
                }
            }

            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["sum_" + columnName] = total.ToString(CultureInfo.InvariantCulture),
                ["matched_rows"] = rows.ToString(CultureInfo.InvariantCulture)
            };
        });
    }

    public VsecIndexLookup SumCsvColumnWhereIntRange(
        string packDir,
        string columnName,
        IReadOnlyDictionary<string, string> keyFields,
        string rangeColumnName,
        int minValue,
        int maxValue,
        string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText =>
        {
            using var reader = new StringReader(dataText);
            string? headerLine = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(headerLine))
                throw new InvalidOperationException("Index has no header.");

            string[] header = SplitCsvLine(headerLine);
            var indexes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < header.Length; i++)
                indexes[header[i]] = i;

            if (!indexes.TryGetValue(columnName, out int sumIndex))
                throw new InvalidOperationException("Index column not found: " + columnName);
            if (!indexes.TryGetValue(rangeColumnName, out int rangeIndex))
                throw new InvalidOperationException("Index column not found: " + rangeColumnName);
            foreach (string key in keyFields.Keys)
            {
                if (!indexes.ContainsKey(key))
                    throw new InvalidOperationException("Index column not found: " + key);
            }

            long total = 0;
            int rows = 0;
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                bool match = true;
                foreach ((string key, string expected) in keyFields)
                {
                    int index = indexes[key];
                    if (index >= fields.Length || !string.Equals(fields[index], expected, StringComparison.OrdinalIgnoreCase))
                    {
                        match = false;
                        break;
                    }
                }

                if (!match || sumIndex >= fields.Length || rangeIndex >= fields.Length)
                    continue;

                if (!int.TryParse(fields[rangeIndex], NumberStyles.Integer, CultureInfo.InvariantCulture, out int rangeValue)
                    || rangeValue < minValue
                    || rangeValue > maxValue)
                {
                    continue;
                }

                if (long.TryParse(fields[sumIndex], NumberStyles.Integer, CultureInfo.InvariantCulture, out long value))
                {
                    total += value;
                    rows++;
                }
            }

            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["sum_" + columnName] = total.ToString(CultureInfo.InvariantCulture),
                ["matched_rows"] = rows.ToString(CultureInfo.InvariantCulture),
                ["min_" + rangeColumnName] = minValue.ToString(CultureInfo.InvariantCulture),
                ["max_" + rangeColumnName] = maxValue.ToString(CultureInfo.InvariantCulture)
            };
        });
    }

    public VsecIndexTableLookup TopCsvRows(string packDir, string sortColumnName, int take, string hardwareContextHex)
    {
        return ReadCsvTable(packDir, hardwareContextHex, dataText =>
        {
            List<IReadOnlyDictionary<string, string>> rows = ReadCsvRowsInternal(dataText);
            return rows
                .OrderByDescending(row => ParseDecimal(row.GetValueOrDefault(sortColumnName, "0")))
                .Take(take)
                .ToList();
        });
    }

    public VsecIndexTableLookup ReadCsvRows(string packDir, int take, string hardwareContextHex)
    {
        return ReadCsvTable(packDir, hardwareContextHex, dataText => ReadCsvRowsInternal(dataText).Take(take).ToList());
    }

    public VsecIndexLookup ReadKeyValueCsv(string packDir, string hardwareContextHex)
    {
        return ReadCsv(packDir, hardwareContextHex, dataText =>
        {
            using var reader = new StringReader(dataText);
            string? headerLine = reader.ReadLine();
            if (string.IsNullOrWhiteSpace(headerLine))
                throw new InvalidOperationException("Index has no header.");

            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                if (fields.Length < 2)
                    continue;

                values[fields[0]] = fields[1];
            }

            return values;
        });
    }

    public VsecPayloadLookup ReadSingleChunkPayload(string packDir, string hardwareContextHex)
    {
        var sw = Stopwatch.StartNew();
        MediaPackManifest manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("DataLense v0.1 pack reader expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
        byte[]? containerBytes = null;
        try
        {
            containerBytes = ReadChunkBytes(packDir, manifest, chunk);
            byte[] payload = VsecChunkCrypto.DecryptSinglePayload(
                containerBytes,
                chunk.BlobSha256,
                chunk.PlainSha256,
                hardwareContext);

            sw.Stop();
            return new VsecPayloadLookup(
                payload,
                containerBytes.LongLength,
                payload.LongLength,
                (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
        finally
        {
            if (containerBytes is not null)
                CryptographicOperations.ZeroMemory(containerBytes);
            CryptographicOperations.ZeroMemory(hardwareContext);
        }
    }

    private static VsecIndexLookup ReadCsv(
        string packDir,
        string hardwareContextHex,
        Func<string, IReadOnlyDictionary<string, string>> readData)
    {
        var sw = Stopwatch.StartNew();
        MediaPackManifest manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("DataLense v0.1 aggregate index expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
        byte[]? containerBytes = null;
        byte[]? payload = null;

        try
        {
            containerBytes = ReadChunkBytes(packDir, manifest, chunk);
            payload = VsecChunkCrypto.DecryptSinglePayload(
                containerBytes,
                chunk.BlobSha256,
                chunk.PlainSha256,
                hardwareContext);

            string text = Encoding.UTF8.GetString(payload);
            int paddingIndex = text.IndexOf("# VSEC_DATALENSE_INDEX_PADDING", StringComparison.Ordinal);
            string dataText = paddingIndex >= 0 ? text[..paddingIndex] : text;
            long payloadDataBytes = Encoding.UTF8.GetByteCount(dataText);
            IReadOnlyDictionary<string, string> fields = readData(dataText);

            sw.Stop();
            return new VsecIndexLookup(fields, containerBytes.LongLength, payloadDataBytes, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
        finally
        {
            if (payload is not null)
                CryptographicOperations.ZeroMemory(payload);
            if (containerBytes is not null)
                CryptographicOperations.ZeroMemory(containerBytes);
            CryptographicOperations.ZeroMemory(hardwareContext);
        }
    }

    private static VsecIndexTableLookup ReadCsvTable(
        string packDir,
        string hardwareContextHex,
        Func<string, IReadOnlyList<IReadOnlyDictionary<string, string>>> readData)
    {
        var sw = Stopwatch.StartNew();
        MediaPackManifest manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("DataLense v0.1 aggregate index expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
        byte[]? containerBytes = null;
        byte[]? payload = null;

        try
        {
            containerBytes = ReadChunkBytes(packDir, manifest, chunk);
            payload = VsecChunkCrypto.DecryptSinglePayload(
                containerBytes,
                chunk.BlobSha256,
                chunk.PlainSha256,
                hardwareContext);

            string text = Encoding.UTF8.GetString(payload);
            int paddingIndex = text.IndexOf("# VSEC_DATALENSE_INDEX_PADDING", StringComparison.Ordinal);
            string dataText = paddingIndex >= 0 ? text[..paddingIndex] : text;
            long payloadDataBytes = Encoding.UTF8.GetByteCount(dataText);
            IReadOnlyList<IReadOnlyDictionary<string, string>> rows = readData(dataText);

            sw.Stop();
            return new VsecIndexTableLookup(rows, containerBytes.LongLength, payloadDataBytes, (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
        }
        finally
        {
            if (payload is not null)
                CryptographicOperations.ZeroMemory(payload);
            if (containerBytes is not null)
                CryptographicOperations.ZeroMemory(containerBytes);
            CryptographicOperations.ZeroMemory(hardwareContext);
        }
    }

    private static IReadOnlyDictionary<string, string> LookupCsvRow(string dataText, string key)
    {
        using var reader = new StringReader(dataText);
        string? headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
            throw new InvalidOperationException("Index has no header.");

        string[] header = SplitCsvLine(headerLine);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;

            string[] fields = SplitCsvLine(line);
            if (fields.Length == 0)
                continue;

            if (!string.Equals(fields[0], key, StringComparison.OrdinalIgnoreCase))
                continue;

            var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < fields.Length; i++)
            {
                string name = i < header.Length ? header[i] : "field_" + i.ToString(CultureInfo.InvariantCulture);
                row[name] = fields[i];
            }

            return row;
        }

        throw new InvalidOperationException("Index key not found: " + key);
    }

    private static IReadOnlyDictionary<string, string> LookupCsvRow(string dataText, IReadOnlyDictionary<string, string> keyFields)
    {
        using var reader = new StringReader(dataText);
        string? headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
            throw new InvalidOperationException("Index has no header.");

        string[] header = SplitCsvLine(headerLine);
        var indexes = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < header.Length; i++)
            indexes[header[i]] = i;

        foreach (string key in keyFields.Keys)
        {
            if (!indexes.ContainsKey(key))
                throw new InvalidOperationException("Index column not found: " + key);
        }

        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;

            string[] fields = SplitCsvLine(line);
            bool match = true;
            foreach ((string key, string expected) in keyFields)
            {
                int index = indexes[key];
                if (index >= fields.Length || !string.Equals(fields[index], expected, StringComparison.OrdinalIgnoreCase))
                {
                    match = false;
                    break;
                }
            }

            if (!match)
                continue;

            var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < fields.Length; i++)
            {
                string name = i < header.Length ? header[i] : "field_" + i.ToString(CultureInfo.InvariantCulture);
                row[name] = fields[i];
            }

            return row;
        }

        throw new InvalidOperationException("Index composite key not found.");
    }

    private static List<IReadOnlyDictionary<string, string>> ReadCsvRowsInternal(string dataText)
    {
        using var reader = new StringReader(dataText);
        string? headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
            throw new InvalidOperationException("Index has no header.");

        string[] header = SplitCsvLine(headerLine);
        var rows = new List<IReadOnlyDictionary<string, string>>();
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;

            string[] fields = SplitCsvLine(line);
            if (fields.Length == 0)
                continue;

            var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < fields.Length; i++)
            {
                string name = i < header.Length ? header[i] : "field_" + i.ToString(CultureInfo.InvariantCulture);
                row[name] = fields[i];
            }

            rows.Add(row);
        }

        return rows;
    }

    private static decimal ParseDecimal(string? value)
    {
        return decimal.TryParse(value, NumberStyles.Number | NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out decimal parsed)
            ? parsed
            : 0m;
    }

    private static MediaPackManifest ReadManifest(string packDir)
    {
        string manifestPath = Path.Combine(packDir, "vsecmedia-manifest.json");
        string manifestBlobPath = Path.Combine(packDir, "vsecmedia-manifest.blob");

        // A6 (docs/REVIEW_REPAIRS_PROTOCOL.md): a sealed manifest wins; a readable one next to it means tampering;
        // with VSEC_DATALENSE_REQUIRE_SEALED=1 a readable manifest is refused altogether.
        bool requireSealed = Environment.GetEnvironmentVariable("VSEC_DATALENSE_REQUIRE_SEALED") == "1";
        bool sealedManifest = File.Exists(manifestBlobPath);
        byte[] manifestBytes;
        if (sealedManifest && File.Exists(manifestPath))
        {
            throw new InvalidOperationException("Readable index manifest next to a sealed one: " + manifestPath);
        }
        else if (!sealedManifest && File.Exists(manifestPath))
        {
            if (requireSealed)
                throw new InvalidOperationException("Readable index manifest refused; a sealed manifest is required: " + manifestPath);
            manifestBytes = File.ReadAllBytes(manifestPath);
        }
        else if (sealedManifest)
        {
            string hardwareContextHex = ResolveHardwareContextHex();
            byte[] hardwareContext = VsecChunkCrypto.ParseHardwareContextV2(hardwareContextHex);
            try
            {
                manifestBytes = VsecChunkCrypto.DecryptSinglePayload(File.ReadAllBytes(manifestBlobPath), hardwareContext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hardwareContext);
            }
        }
        else
        {
            throw new InvalidOperationException("Index manifest not found: " + manifestPath);
        }

        MediaPackManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<MediaPackManifest>(manifestBytes, JsonOptions);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(manifestBytes);
        }

        if (manifest is null)
            throw new InvalidOperationException("Index manifest parse failed.");
        if (manifest.Chunks.Count != manifest.ChunkCount)
            throw new InvalidOperationException("Index manifest chunk count mismatch.");
        string folder = Path.GetFileName(Path.GetFullPath(packDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (!string.IsNullOrEmpty(manifest.PackId) && !string.Equals(manifest.PackId, folder, StringComparison.Ordinal))
            throw new InvalidOperationException("Index manifest belongs to pack " + manifest.PackId + ", read from " + folder + ".");
        if (string.IsNullOrEmpty(manifest.PackId) && requireSealed)
            throw new InvalidOperationException("Index manifest without pack id refused; a bound pack is required.");
        return manifest;
    }

    private static byte[] ReadChunkBytes(string packDir, MediaPackManifest manifest, MediaChunkInfo chunk)
    {
        if (!string.IsNullOrWhiteSpace(manifest.ObjectBlob))
            throw new InvalidOperationException("DataLense v0.1 lab reader expects chunk files, not object-blob packs.");

        string chunkPath = Path.Combine(packDir, chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(chunkPath))
            throw new InvalidOperationException("Index chunk blob not found: " + chunkPath);

        return File.ReadAllBytes(chunkPath);
    }

    internal static bool ManifestExists(string packDir)
    {
        return File.Exists(Path.Combine(packDir, "vsecmedia-manifest.json"))
            || File.Exists(Path.Combine(packDir, "vsecmedia-manifest.blob"));
    }

    private static string ResolveHardwareContextHex()
    {
        string? configured = Environment.GetEnvironmentVariable("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX");
        if (!string.IsNullOrWhiteSpace(configured))
            return configured;

        string? root = Path.GetPathRoot(AppContext.BaseDirectory);
        if (!string.IsNullOrWhiteSpace(root))
        {
            string contextPath = Path.Combine(root, "VSEC", "hardware_context.hex");
            if (File.Exists(contextPath))
                return File.ReadAllText(contextPath).Trim();
        }

        throw new InvalidOperationException("VSEC hardware context not available for sealed DataLense manifest.");
    }

    private static string[] SplitCsvLine(string line)
    {
        var fields = new List<string>();
        var current = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char ch = line[i];
            if (ch == '"')
            {
                if (quoted && i + 1 < line.Length && line[i + 1] == '"')
                {
                    current.Append('"');
                    i++;
                }
                else
                {
                    quoted = !quoted;
                }

                continue;
            }

            if (ch == ',' && !quoted)
            {
                fields.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(ch);
        }

        fields.Add(current.ToString());
        return fields.ToArray();
    }

    private sealed class MediaPackManifest
    {
        [JsonPropertyName("chunk_count")]
        public int ChunkCount { get; set; }

        [JsonPropertyName("pack_id")]
        public string PackId { get; set; } = "";

        [JsonPropertyName("object_blob")]
        public string? ObjectBlob { get; set; }

        [JsonPropertyName("chunks")]
        public List<MediaChunkInfo> Chunks { get; set; } = new();
    }

    private sealed class MediaChunkInfo
    {
        [JsonPropertyName("index")]
        public int Index { get; set; }

        [JsonPropertyName("relative_path")]
        public string RelativePath { get; set; } = "";

        [JsonPropertyName("plain_sha256")]
        public string PlainSha256 { get; set; } = "";

        [JsonPropertyName("blob_sha256")]
        public string BlobSha256 { get; set; } = "";
    }
}

internal static class VsecChunkCrypto
{
    private const string InfoLabel = "VSEC_VAULT_V2";
    private const int HeaderLen = 128;
    private const uint VersionV12 = 3;
    private const uint HeaderFlagLineageRequired = 0x00000001;
    private const int NonceLen = 12;
    private const int TagLen = 16;

    private static readonly byte[] MagicBinary16 =
    [
        0x93, 0xA7, 0xF1, 0xC2,
        0x4D, 0x88, 0xE3, 0x11,
        0x7A, 0x5C, 0xB9, 0x02,
        0xD4, 0x6F, 0x21, 0x8E
    ];

    public static byte[] DecryptSinglePayload(byte[] containerBytes, string expectedBlobSha256, string expectedPlainSha256, byte[] hardwareContext)
    {
        string blobSha = Convert.ToHexString(SHA256.HashData(containerBytes)).ToLowerInvariant();
        if (!string.Equals(blobSha, expectedBlobSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("VSEC chunk blob hash mismatch.");

        byte[] innerPlain = DecryptContainerV12(containerBytes, hardwareContext);
        byte[] payload = ExtractSinglePayload(innerPlain);
        CryptographicOperations.ZeroMemory(innerPlain);

        string plainSha = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        if (!string.Equals(plainSha, expectedPlainSha256, StringComparison.OrdinalIgnoreCase))
        {
            CryptographicOperations.ZeroMemory(payload);
            throw new InvalidOperationException("VSEC chunk payload hash mismatch.");
        }

        return payload;
    }

    public static byte[] DecryptSinglePayload(byte[] containerBytes, byte[] hardwareContext)
    {
        byte[] innerPlain = DecryptContainerV12(containerBytes, hardwareContext);
        try
        {
            return ExtractSinglePayload(innerPlain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(innerPlain);
        }
    }

    public static byte[] EncryptSinglePayload(byte[] payload, byte[] hardwareContext)
    {
        byte[] innerPlain = BuildSinglePayloadInner(payload);
        try
        {
            return EncryptContainerV12(innerPlain, hardwareContext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(innerPlain);
        }
    }

    public static byte[] ParseHardwareContextV2(string hex)
    {
        string value = hex.Trim();
        if (value.Length == 0 || value.Length % 2 != 0)
            throw new InvalidOperationException("Invalid hardware context hex length.");

        byte[] result = new byte[value.Length / 2];
        for (int i = 0; i < result.Length; i++)
            result[i] = Convert.ToByte(value.Substring(i * 2, 2), 16);
        if (result.Length != 28)
            throw new InvalidOperationException("hardware_context_v2 must be exactly 28 bytes.");
        return result;
    }

    private static byte[] DecryptContainerV12(byte[] containerBytes, byte[] hardwareContext)
    {
        ParseHeaderV12(containerBytes, out ulong ciphertextLen, out byte[] saltRoot, out byte[] adRoot, out byte[] outerRoot, out uint flags);
        if ((flags & HeaderFlagLineageRequired) != 0)
            throw new InvalidOperationException("Lineage-bound VSEC chunks are not supported by DataLense v0.1 lab reader.");
        if ((ulong)containerBytes.Length != HeaderLen + ciphertextLen)
            throw new InvalidOperationException("VSEC chunk container length mismatch.");

        byte[] ciphertextPayload = new byte[(int)ciphertextLen];
        Buffer.BlockCopy(containerBytes, HeaderLen, ciphertextPayload, 0, (int)ciphertextLen);

        byte[] outerCheck = SHA256.HashData(ciphertextPayload);
        if (!FixedTimeEquals32(outerCheck, outerRoot))
            throw new InvalidOperationException("VSEC chunk outer root mismatch.");

        byte[] key = HkdfSha256(saltRoot, hardwareContext, InfoLabel, 32);
        byte[] plaintext = AesGcmDecrypt(key, ciphertextPayload, adRoot);
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(ciphertextPayload);
        return plaintext;
    }

    private static byte[] EncryptContainerV12(byte[] plaintext, byte[] hardwareContext)
    {
        byte[] saltRoot = RandomNumberGenerator.GetBytes(32);
        byte[] adRoot = RandomNumberGenerator.GetBytes(32);
        byte[] key = HkdfSha256(saltRoot, hardwareContext, InfoLabel, 32);
        byte[] ciphertextPayload = AesGcmEncrypt(key, plaintext, adRoot);
        byte[] outerRoot = SHA256.HashData(ciphertextPayload);

        byte[] container = new byte[HeaderLen + ciphertextPayload.Length];
        Buffer.BlockCopy(MagicBinary16, 0, container, 0, MagicBinary16.Length);
        WriteU32LE(container, 16, VersionV12);
        WriteU64LE(container, 20, (ulong)ciphertextPayload.Length);
        Buffer.BlockCopy(saltRoot, 0, container, 28, 32);
        Buffer.BlockCopy(adRoot, 0, container, 60, 32);
        Buffer.BlockCopy(outerRoot, 0, container, 92, 32);
        WriteU32LE(container, 124, 0);
        Buffer.BlockCopy(ciphertextPayload, 0, container, HeaderLen, ciphertextPayload.Length);

        CryptographicOperations.ZeroMemory(saltRoot);
        CryptographicOperations.ZeroMemory(adRoot);
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(ciphertextPayload);
        CryptographicOperations.ZeroMemory(outerRoot);
        return container;
    }

    private static byte[] BuildSinglePayloadInner(byte[] payload)
    {
        byte[] payloadSha = SHA256.HashData(payload);
        byte[] path = Encoding.ASCII.GetBytes("payload.bin");
        using var output = new MemoryStream();
        output.Write(Encoding.ASCII.GetBytes("INNR"));
        WriteU32LE(output, 1);
        WriteU32LE(output, 1);
        output.Write(payloadSha);
        output.Write(payloadSha);
        WriteU32LE(output, (uint)path.Length);
        output.Write(path);
        WriteU64LE(output, (ulong)payload.Length);
        output.Write(payload);
        CryptographicOperations.ZeroMemory(payloadSha);
        return output.ToArray();
    }

    private static byte[] ExtractSinglePayload(byte[] innerPlain)
    {
        int offset = 0;
        string magic = ReadAscii(innerPlain, ref offset, 4);
        if (!string.Equals(magic, "INNR", StringComparison.Ordinal))
            throw new InvalidOperationException("Bad VSEC inner magic.");

        uint version = ReadU32LE(innerPlain, ref offset);
        if (version != 1)
            throw new InvalidOperationException("Bad VSEC inner version.");

        uint entryCount = ReadU32LE(innerPlain, ref offset);
        if (entryCount != 1)
            throw new InvalidOperationException("VSEC media chunk must contain exactly one entry.");

        _ = ReadBytes(innerPlain, ref offset, 32);
        byte[] entrySha = ReadBytes(innerPlain, ref offset, 32);
        int pathLen = checked((int)ReadU32LE(innerPlain, ref offset));
        string relPath = ReadAscii(innerPlain, ref offset, pathLen);
        if (!string.Equals(relPath, "payload.bin", StringComparison.Ordinal))
            throw new InvalidOperationException("VSEC media chunk entry must be payload.bin.");

        int dataLen = checked((int)ReadU64LE(innerPlain, ref offset));
        byte[] payload = ReadBytes(innerPlain, ref offset, dataLen);
        if (offset != innerPlain.Length)
            throw new InvalidOperationException("VSEC inner payload has trailing bytes.");

        byte[] actualSha = SHA256.HashData(payload);
        if (!FixedTimeEquals32(actualSha, entrySha))
        {
            CryptographicOperations.ZeroMemory(payload);
            throw new InvalidOperationException("VSEC inner payload sha mismatch.");
        }

        return payload;
    }

    private static byte[] AesGcmDecrypt(byte[] key32, byte[] ciphertextPayload, byte[] associatedData)
    {
        if (ciphertextPayload.Length < NonceLen + TagLen)
            throw new InvalidOperationException("VSEC chunk ciphertext is too small.");

        byte[] nonce = new byte[NonceLen];
        byte[] tag = new byte[TagLen];
        Buffer.BlockCopy(ciphertextPayload, 0, nonce, 0, NonceLen);
        Buffer.BlockCopy(ciphertextPayload, NonceLen, tag, 0, TagLen);

        int ciphertextLen = ciphertextPayload.Length - NonceLen - TagLen;
        byte[] ciphertext = new byte[ciphertextLen];
        byte[] plaintext = new byte[ciphertextLen];
        Buffer.BlockCopy(ciphertextPayload, NonceLen + TagLen, ciphertext, 0, ciphertextLen);

        try
        {
            using var gcm = new AesGcm(key32, TagLen);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private static byte[] AesGcmEncrypt(byte[] key32, byte[] plaintext, byte[] associatedData)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLen);
        byte[] tag = new byte[TagLen];
        byte[] ciphertext = new byte[plaintext.Length];
        try
        {
            using var gcm = new AesGcm(key32, TagLen);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

            byte[] payload = new byte[NonceLen + TagLen + ciphertext.Length];
            Buffer.BlockCopy(nonce, 0, payload, 0, NonceLen);
            Buffer.BlockCopy(tag, 0, payload, NonceLen, TagLen);
            Buffer.BlockCopy(ciphertext, 0, payload, NonceLen + TagLen, ciphertext.Length);
            return payload;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private static byte[] HkdfSha256(byte[] salt32, byte[] ikm, string infoAscii, int length)
    {
        byte[] info = Encoding.ASCII.GetBytes(infoAscii);
        byte[] prk;
        using (var hmac = new HMACSHA256(salt32))
        {
            prk = hmac.ComputeHash(ikm);
        }

        byte[] okm = new byte[length];
        byte[] previous = [];
        int offset = 0;
        for (int i = 1; offset < length; i++)
        {
            using var hmac = new HMACSHA256(prk);
            byte[] input = new byte[previous.Length + info.Length + 1];
            Buffer.BlockCopy(previous, 0, input, 0, previous.Length);
            Buffer.BlockCopy(info, 0, input, previous.Length, info.Length);
            input[^1] = (byte)i;
            previous = hmac.ComputeHash(input);

            int take = Math.Min(previous.Length, length - offset);
            Buffer.BlockCopy(previous, 0, okm, offset, take);
            offset += take;
        }

        CryptographicOperations.ZeroMemory(prk);
        return okm;
    }

    private static void ParseHeaderV12(byte[] bytes, out ulong ciphertextLen, out byte[] saltRoot32, out byte[] adRoot32, out byte[] outerRoot32, out uint flags)
    {
        if (bytes.Length < HeaderLen)
            throw new InvalidOperationException("VSEC container too small.");

        for (int i = 0; i < MagicBinary16.Length; i++)
        {
            if (bytes[i] != MagicBinary16[i])
                throw new InvalidOperationException("Bad VSEC container magic.");
        }

        uint version = ReadU32LE(bytes, 16);
        if (version != VersionV12)
            throw new InvalidOperationException("Bad VSEC container version.");

        ciphertextLen = ReadU64LE(bytes, 20);
        saltRoot32 = new byte[32];
        adRoot32 = new byte[32];
        outerRoot32 = new byte[32];
        Buffer.BlockCopy(bytes, 28, saltRoot32, 0, 32);
        Buffer.BlockCopy(bytes, 60, adRoot32, 0, 32);
        Buffer.BlockCopy(bytes, 92, outerRoot32, 0, 32);
        flags = ReadU32LE(bytes, 124);
    }

    private static string ReadAscii(byte[] buffer, ref int offset, int length)
    {
        string value = Encoding.ASCII.GetString(buffer, offset, length);
        offset += length;
        return value;
    }

    private static byte[] ReadBytes(byte[] buffer, ref int offset, int length)
    {
        byte[] value = new byte[length];
        Buffer.BlockCopy(buffer, offset, value, 0, length);
        offset += length;
        return value;
    }

    private static uint ReadU32LE(byte[] buffer, ref int offset)
    {
        uint value = ReadU32LE(buffer, offset);
        offset += 4;
        return value;
    }

    private static ulong ReadU64LE(byte[] buffer, ref int offset)
    {
        ulong value = ReadU64LE(buffer, offset);
        offset += 8;
        return value;
    }

    private static uint ReadU32LE(byte[] buffer, int offset)
    {
        return (uint)(buffer[offset] | buffer[offset + 1] << 8 | buffer[offset + 2] << 16 | buffer[offset + 3] << 24);
    }

    private static ulong ReadU64LE(byte[] buffer, int offset)
    {
        return
            (ulong)buffer[offset] |
            ((ulong)buffer[offset + 1] << 8) |
            ((ulong)buffer[offset + 2] << 16) |
            ((ulong)buffer[offset + 3] << 24) |
            ((ulong)buffer[offset + 4] << 32) |
            ((ulong)buffer[offset + 5] << 40) |
            ((ulong)buffer[offset + 6] << 48) |
            ((ulong)buffer[offset + 7] << 56);
    }

    private static bool FixedTimeEquals32(byte[] left, byte[] right)
    {
        return left.Length == 32 && right.Length == 32 && CryptographicOperations.FixedTimeEquals(left, right);
    }

    private static void WriteU32LE(Stream stream, uint value)
    {
        Span<byte> bytes = stackalloc byte[4];
        bytes[0] = (byte)value;
        bytes[1] = (byte)(value >> 8);
        bytes[2] = (byte)(value >> 16);
        bytes[3] = (byte)(value >> 24);
        stream.Write(bytes);
    }

    private static void WriteU64LE(Stream stream, ulong value)
    {
        Span<byte> bytes = stackalloc byte[8];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(value >> (i * 8));
        stream.Write(bytes);
    }

    private static void WriteU32LE(byte[] buffer, int offset, uint value)
    {
        buffer[offset] = (byte)value;
        buffer[offset + 1] = (byte)(value >> 8);
        buffer[offset + 2] = (byte)(value >> 16);
        buffer[offset + 3] = (byte)(value >> 24);
    }

    private static void WriteU64LE(byte[] buffer, int offset, ulong value)
    {
        for (int i = 0; i < 8; i++)
            buffer[offset + i] = (byte)(value >> (i * 8));
    }
}
