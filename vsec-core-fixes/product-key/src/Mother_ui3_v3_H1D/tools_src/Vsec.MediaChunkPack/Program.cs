using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vsec.MediaChunkPack;

internal static class Program
{
    private const int DefaultChunkMb = 128;
    private const string PayloadName = "payload.bin";
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0)
            {
                PrintUsage();
                return 1;
            }

            return args[0] switch
            {
                "pack-v12" => PackV12(args),
                "pack-fast-v12" => PackFastV12(args),
                "pack-blob-v12" => PackBlobV12(args),
                "restore-v12" => RestoreV12(args),
                "bench-window-v12" => BenchWindowV12(args),
                "bench-lookup-city-v12" => BenchLookupCityV12(args),
                "bench-lookup-csv-key-v12" => BenchLookupCsvKeyV12(args),
                "bench-lookup-csv-keys-v12" => BenchLookupCsvKeysV12(args),
                "verify-manifest" => VerifyManifest(args),
                _ => UsageError("Unknown command: " + args[0])
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("ERROR: " + ex.GetType().Name + ": " + ex.Message);
            return 1;
        }
    }

    private static int PackV12(string[] args)
    {
        if (args.Length < 4)
            return UsageError("pack-v12 expects <source_file> <output_pack_dir> --hardware-context <HEX56>.");

        string sourcePath = Path.GetFullPath(args[1]);
        string packDir = Path.GetFullPath(args[2]);
        string? hardwareContext = null;
        long chunkBytes = DefaultChunkMb * 1024L * 1024L;
        string? builderDll = null;

        for (int i = 3; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--chunk-mb")
            {
                int chunkMb = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                chunkBytes = chunkMb * 1024L * 1024L;
                continue;
            }

            if (args[i] == "--chunk-kb")
            {
                int chunkKb = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                chunkBytes = chunkKb * 1024L;
                continue;
            }

            if (args[i] == "--builder")
            {
                builderDll = RequireValue(args, ref i);
                continue;
            }

            return UsageError("Unknown pack-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (!File.Exists(sourcePath))
            throw new InvalidOperationException("Source file does not exist.");
        if (chunkBytes <= 0 || chunkBytes > 1024L * 1024L * 1024L)
            throw new InvalidOperationException("Chunk size must be between 1 byte and 1 GB.");

        builderDll = ResolveBuilder(builderDll);
        EnsureCleanOrEmptyDirectory(packDir);

        string chunksDir = Path.Combine(packDir, "chunks");
        string workDir = Path.Combine(packDir, ".work");
        Directory.CreateDirectory(chunksDir);
        Directory.CreateDirectory(workDir);

        var sourceInfo = new FileInfo(sourcePath);
        int chunkCount = checked((int)((sourceInfo.Length + chunkBytes - 1) / chunkBytes));
        string sourceSha = HashFileHex(sourcePath);
        var chunks = new List<MediaChunkInfo>(chunkCount);
        var chunkFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        Console.WriteLine("packing_source: " + sourcePath);
        Console.WriteLine("source_bytes: " + sourceInfo.Length.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("source_sha256: " + sourceSha);
        Console.WriteLine("chunk_bytes: " + chunkBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count: " + chunkCount.ToString(CultureInfo.InvariantCulture));

        byte[] buffer = new byte[Math.Min(chunkBytes, 16 * 1024 * 1024)];
        using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, buffer.Length, FileOptions.SequentialScan);

        for (int index = 0; index < chunkCount; index++)
        {
            string chunkId = "chunk_" + index.ToString("D6", CultureInfo.InvariantCulture);
            string chunkFileName = CreateOpaqueBlobFileName(chunkFileNames);
            string chunkWorkDir = Path.Combine(workDir, chunkId);
            string payloadPath = Path.Combine(chunkWorkDir, PayloadName);
            string chunkBlobPath = Path.Combine(chunksDir, chunkFileName);
            Directory.CreateDirectory(chunkWorkDir);

            long remainingInChunk = Math.Min(chunkBytes, sourceInfo.Length - input.Position);
            using (var output = new FileStream(payloadPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, buffer.Length, FileOptions.SequentialScan))
            {
                CopyExactly(input, output, remainingInChunk, buffer);
            }

            string rawSha = HashFileHex(payloadPath);
            RunDotnet(builderDll, "--build-v12", chunkWorkDir, chunkBlobPath, "--hardware-context", hardwareContext);
            string blobSha = HashFileHex(chunkBlobPath);
            long blobBytes = new FileInfo(chunkBlobPath).Length;

            chunks.Add(new MediaChunkInfo
            {
                Index = index,
                RelativePath = "chunks/" + chunkFileName,
                PlainBytes = remainingInChunk,
                PlainSha256 = rawSha,
                BlobBytes = blobBytes,
                BlobSha256 = blobSha
            });

            Directory.Delete(chunkWorkDir, recursive: true);
            Console.WriteLine("packed_chunk: " + (index + 1).ToString(CultureInfo.InvariantCulture) + "/" + chunkCount.ToString(CultureInfo.InvariantCulture));
        }

        Directory.Delete(workDir, recursive: true);

        var manifest = new MediaPackManifest
        {
            Format = "vsec.media.chunkpack.v0.1",
            PackageKind = "vsec.media.v12-chunk-pack",
            SourceFileName = Path.GetFileName(sourcePath),
            OriginalBytes = sourceInfo.Length,
            OriginalSha256 = sourceSha,
            ChunkBytes = chunkBytes,
            ChunkCount = chunkCount,
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            HardwareContextSha256 = Sha256Hex(hardwareContext.Trim()),
            RestoreMode = "stitch-before-playback",
            ObjectBlob = null,
            Chunks = chunks
        };

        WriteManifest(packDir, manifest);
        Console.WriteLine("OK: vsec media chunk-pack created");
        Console.WriteLine("manifest: " + Path.Combine(packDir, "vsecmedia-manifest.json"));
        return 0;
    }

    private static int PackFastV12(string[] args)
    {
        if (args.Length < 4)
            return UsageError("pack-fast-v12 expects <source_file> <output_pack_dir> --hardware-context <HEX56> | --hardware-context-stdin [--seal-manifest].");

        string sourcePath = Path.GetFullPath(args[1]);
        string packDir = Path.GetFullPath(args[2]);
        string? hardwareContext = null;
        long chunkBytes = DefaultChunkMb * 1024L * 1024L;
        bool sealManifest = false;

        for (int i = 3; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            // Product-key patch: the context on standard input (one hex line), not on the command line.
            if (args[i] == "--hardware-context-stdin")
            {
                hardwareContext = Console.In.ReadLine()?.Trim();
                continue;
            }

            // Product-key patch: the manifest sealed and padded, bound to its folder, as the repaired writer of E39 to
            // E42 does; no readable manifest with source name, exact length and digests of the clear content.
            if (args[i] == "--seal-manifest")
            {
                sealManifest = true;
                continue;
            }

            if (args[i] == "--chunk-mb")
            {
                int chunkMb = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                chunkBytes = chunkMb * 1024L * 1024L;
                continue;
            }

            if (args[i] == "--chunk-kb")
            {
                int chunkKb = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                chunkBytes = chunkKb * 1024L;
                continue;
            }

            return UsageError("Unknown pack-fast-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (!File.Exists(sourcePath))
            throw new InvalidOperationException("Source file does not exist.");
        if (chunkBytes <= 0 || chunkBytes > 1024L * 1024L * 1024L)
            throw new InvalidOperationException("Chunk size must be between 1 byte and 1 GB.");

        byte[] hardwareContextBytes = LocalChunkCrypto.ParseHardwareContextV2(hardwareContext);
        EnsureCleanOrEmptyDirectory(packDir);

        string chunksDir = Path.Combine(packDir, "chunks");
        Directory.CreateDirectory(chunksDir);

        var sourceInfo = new FileInfo(sourcePath);
        int chunkCount = checked((int)((sourceInfo.Length + chunkBytes - 1) / chunkBytes));
        var chunks = new List<MediaChunkInfo>(chunkCount);
        var chunkFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!sealManifest)
            Console.WriteLine("packing_source: " + sourcePath);
        Console.WriteLine("source_bytes: " + sourceInfo.Length.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_bytes: " + chunkBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count: " + chunkCount.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("packer: in-process-v12");

        byte[] buffer = new byte[16 * 1024 * 1024];
        using var sourceHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, buffer.Length, FileOptions.SequentialScan);

        for (int index = 0; index < chunkCount; index++)
        {
            string chunkFileName = CreateOpaqueBlobFileName(chunkFileNames);
            string chunkBlobPath = Path.Combine(chunksDir, chunkFileName);
            long remainingInChunk = Math.Min(chunkBytes, sourceInfo.Length - input.Position);

            byte[] payload = ReadChunkPayload(input, remainingInChunk, buffer, sourceHasher);
            string rawSha = ToLowerHex(SHA256.HashData(payload));

            byte[] containerBytes = FastV12Container.BuildSinglePayload(payload, hardwareContextBytes);
            File.WriteAllBytes(chunkBlobPath, containerBytes);

            string blobSha = ToLowerHex(SHA256.HashData(containerBytes));
            long blobBytes = containerBytes.LongLength;

            chunks.Add(new MediaChunkInfo
            {
                Index = index,
                RelativePath = "chunks/" + chunkFileName,
                PlainBytes = remainingInChunk,
                PlainSha256 = rawSha,
                BlobBytes = blobBytes,
                BlobSha256 = blobSha
            });

            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(containerBytes);

            Console.WriteLine("packed_chunk: " + (index + 1).ToString(CultureInfo.InvariantCulture) + "/" + chunkCount.ToString(CultureInfo.InvariantCulture));
        }

        string sourceSha = ToLowerHex(sourceHasher.GetHashAndReset());
        if (!sealManifest)
            Console.WriteLine("source_sha256: " + sourceSha);

        var manifest = new MediaPackManifest
        {
            Format = "vsec.media.chunkpack.v0.1",
            PackageKind = "vsec.media.v12-chunk-pack",
            SourceFileName = Path.GetFileName(sourcePath),
            OriginalBytes = sourceInfo.Length,
            OriginalSha256 = sourceSha,
            ChunkBytes = chunkBytes,
            ChunkCount = chunkCount,
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            HardwareContextSha256 = Sha256Hex(hardwareContext.Trim()),
            RestoreMode = "sliding-window-chunks",
            ObjectBlob = null,
            Chunks = chunks
        };

        if (sealManifest)
        {
            manifest.PackId = Path.GetFileName(packDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            manifest.HardwareContextSha256 = null;
            WriteSealedManifest(packDir, manifest, hardwareContextBytes);
            CryptographicOperations.ZeroMemory(hardwareContextBytes);
            Console.WriteLine("OK: fast vsec media chunk-pack created (sealed manifest)");
            return 0;
        }

        WriteManifest(packDir, manifest);
        Console.WriteLine("OK: fast vsec media chunk-pack created");
        Console.WriteLine("manifest: " + Path.Combine(packDir, "vsecmedia-manifest.json"));
        return 0;
    }

    private static int RestoreV12(string[] args)
    {
        if (args.Length < 4)
            return UsageError("restore-v12 expects <pack_dir> <output_file> --hardware-context <HEX56>.");

        string packDir = Path.GetFullPath(args[1]);
        string outputFile = Path.GetFullPath(args[2]);
        string? hardwareContext = null;
        string? builderDll = null;
        string? workRoot = null;
        bool overwrite = false;

        for (int i = 3; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--builder")
            {
                builderDll = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--overwrite")
            {
                overwrite = true;
                continue;
            }

            if (args[i] == "--work-dir")
            {
                workRoot = RequireValue(args, ref i);
                continue;
            }

            return UsageError("Unknown restore-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");

        builderDll = ResolveBuilder(builderDll);
        var manifest = ReadManifest(packDir);
        if (File.Exists(outputFile) && !overwrite)
            throw new InvalidOperationException("Output file exists. Pass --overwrite to replace it.");

        string? outputDir = Path.GetDirectoryName(outputFile);
        if (!string.IsNullOrWhiteSpace(outputDir))
            Directory.CreateDirectory(outputDir);

        string baseWorkDir = !string.IsNullOrWhiteSpace(workRoot)
            ? Path.GetFullPath(workRoot)
            : Path.Combine(
                !string.IsNullOrWhiteSpace(outputDir) ? outputDir : Path.GetTempPath(),
                ".restore-work-" + Guid.NewGuid().ToString("N"));

        if (Directory.Exists(baseWorkDir))
            Directory.Delete(baseWorkDir, recursive: true);

        byte[] buffer = new byte[16 * 1024 * 1024];
        try
        {
            Directory.CreateDirectory(baseWorkDir);

            using (var output = new FileStream(outputFile, FileMode.Create, FileAccess.Write, FileShare.None, buffer.Length, FileOptions.SequentialScan))
            {
                foreach (var chunk in manifest.Chunks.OrderBy(c => c.Index))
                {
                    string chunkBlob = Path.Combine(packDir, chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
                    string chunkOutDir = Path.Combine(baseWorkDir, "chunk_" + chunk.Index.ToString("D6", CultureInfo.InvariantCulture));
                    Directory.CreateDirectory(chunkOutDir);

                    string actualBlobSha = HashFileHex(chunkBlob);
                    if (!StringComparer.OrdinalIgnoreCase.Equals(actualBlobSha, chunk.BlobSha256))
                        throw new InvalidOperationException("Chunk blob hash mismatch: " + chunk.RelativePath);

                    RunDotnet(builderDll, "--unpack-v12", chunkBlob, chunkOutDir, "--hardware-context", hardwareContext);

                    string payloadPath = Path.Combine(chunkOutDir, PayloadName);
                    string actualPlainSha = HashFileHex(payloadPath);
                    if (!StringComparer.OrdinalIgnoreCase.Equals(actualPlainSha, chunk.PlainSha256))
                        throw new InvalidOperationException("Chunk plain hash mismatch: " + chunk.RelativePath);

                    using (var input = new FileStream(payloadPath, FileMode.Open, FileAccess.Read, FileShare.Read, buffer.Length, FileOptions.SequentialScan))
                    {
                        input.CopyTo(output, buffer.Length);
                    }

                    Directory.Delete(chunkOutDir, recursive: true);
                    Console.WriteLine("restored_chunk: " + (chunk.Index + 1).ToString(CultureInfo.InvariantCulture) + "/" + manifest.ChunkCount.ToString(CultureInfo.InvariantCulture));
                }

                output.Flush(true);
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(baseWorkDir))
                    Directory.Delete(baseWorkDir, recursive: true);
            }
            catch
            {
                // Restore scratch data is temporary; callers may clean stale work folders later.
            }
        }

        string restoredSha = HashFileHex(outputFile);
        if (!StringComparer.OrdinalIgnoreCase.Equals(restoredSha, manifest.OriginalSha256))
            throw new InvalidOperationException("Restored file hash mismatch.");

        Console.WriteLine("OK: media restored");
        Console.WriteLine("output_file: " + outputFile);
        Console.WriteLine("sha256: " + restoredSha);
        return 0;
    }

    private static int PackBlobV12(string[] args)
    {
        if (args.Length < 4)
            return UsageError("pack-blob-v12 expects <source_file> <output_pack_dir> --hardware-context <HEX56>.");

        string sourcePath = Path.GetFullPath(args[1]);
        string packDir = Path.GetFullPath(args[2]);
        string? hardwareContext = null;
        int chunkMb = 80;
        string? builderDll = null;

        for (int i = 3; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--chunk-mb")
            {
                chunkMb = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                continue;
            }

            if (args[i] == "--builder")
            {
                builderDll = RequireValue(args, ref i);
                continue;
            }

            return UsageError("Unknown pack-blob-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (!File.Exists(sourcePath))
            throw new InvalidOperationException("Source file does not exist.");
        if (chunkMb <= 0 || chunkMb > 1024)
            throw new InvalidOperationException("--chunk-mb must be between 1 and 1024.");

        builderDll = ResolveBuilder(builderDll);
        EnsureCleanOrEmptyDirectory(packDir);

        string objectBlobPath = Path.Combine(packDir, "objects.blob");
        string workDir = Path.Combine(packDir, ".work");
        Directory.CreateDirectory(workDir);

        var sourceInfo = new FileInfo(sourcePath);
        long chunkBytes = chunkMb * 1024L * 1024L;
        int chunkCount = checked((int)((sourceInfo.Length + chunkBytes - 1) / chunkBytes));
        string sourceSha = HashFileHex(sourcePath);
        var chunks = new List<MediaChunkInfo>(chunkCount);
        var stagedBlobs = new List<(int Index, string Path, long RealBytes, string PlainSha, string BlobSha, long BlobBytes)>(chunkCount);

        Console.WriteLine("packing_source: " + sourcePath);
        Console.WriteLine("source_bytes: " + sourceInfo.Length.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("source_sha256: " + sourceSha);
        Console.WriteLine("chunk_bytes: " + chunkBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count: " + chunkCount.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("object_store: objects.blob");

        byte[] buffer = new byte[Math.Min(chunkBytes, 16 * 1024 * 1024)];
        using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, buffer.Length, FileOptions.SequentialScan);

        for (int index = 0; index < chunkCount; index++)
        {
            string chunkId = "chunk_" + index.ToString("D6", CultureInfo.InvariantCulture);
            string chunkWorkDir = Path.Combine(workDir, chunkId);
            string payloadPath = Path.Combine(chunkWorkDir, PayloadName);
            string chunkBlobPath = Path.Combine(workDir, chunkId + ".vsecchunk.blob");
            Directory.CreateDirectory(chunkWorkDir);

            long realBytes = Math.Min(chunkBytes, sourceInfo.Length - input.Position);
            using (var output = new FileStream(payloadPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, buffer.Length, FileOptions.SequentialScan))
            {
                CopyExactly(input, output, realBytes, buffer);
                WriteZeroPadding(output, chunkBytes - realBytes, buffer);
            }

            string plainSha = HashFileHex(payloadPath);
            RunDotnet(builderDll, "--build-v12", chunkWorkDir, chunkBlobPath, "--hardware-context", hardwareContext);
            string blobSha = HashFileHex(chunkBlobPath);
            long blobBytes = new FileInfo(chunkBlobPath).Length;
            stagedBlobs.Add((index, chunkBlobPath, realBytes, plainSha, blobSha, blobBytes));

            Directory.Delete(chunkWorkDir, recursive: true);
            Console.WriteLine("sealed_chunk: " + (index + 1).ToString(CultureInfo.InvariantCulture) + "/" + chunkCount.ToString(CultureInfo.InvariantCulture));
        }

        Shuffle(stagedBlobs);
        using (var objectBlob = new FileStream(objectBlobPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 16 * 1024 * 1024, FileOptions.SequentialScan))
        {
            foreach ((int index, string path, long realBytes, string plainSha, string blobSha, long blobBytes) in stagedBlobs)
            {
                long offset = objectBlob.Position;
                using (var chunkInput = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024 * 1024, FileOptions.SequentialScan))
                {
                    chunkInput.CopyTo(objectBlob, 16 * 1024 * 1024);
                }

                chunks.Add(new MediaChunkInfo
                {
                    Index = index,
                    RelativePath = "objects.blob",
                    PlainBytes = realBytes,
                    PlainSha256 = plainSha,
                    BlobBytes = blobBytes,
                    BlobSha256 = blobSha,
                    ObjectOffset = offset,
                    ObjectLength = blobBytes
                });

                File.Delete(path);
            }

            objectBlob.Flush(true);
        }

        Directory.Delete(workDir, recursive: true);

        var manifest = new MediaPackManifest
        {
            Format = "vsec.media.chunkpack.v0.2",
            PackageKind = "vsec.media.v12-object-blob-window",
            SourceFileName = Path.GetFileName(sourcePath),
            OriginalBytes = sourceInfo.Length,
            OriginalSha256 = sourceSha,
            ChunkBytes = chunkBytes,
            ChunkCount = chunkCount,
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            HardwareContextSha256 = Sha256Hex(hardwareContext.Trim()),
            RestoreMode = "sliding-window-object-blob",
            ObjectBlob = "objects.blob",
            Chunks = chunks.OrderBy(c => c.Index).ToList()
        };

        WriteManifest(packDir, manifest);
        Console.WriteLine("OK: vsec media object-blob pack created");
        Console.WriteLine("manifest: " + Path.Combine(packDir, "vsecmedia-manifest.json"));
        Console.WriteLine("objects_blob: " + objectBlobPath);
        return 0;
    }

    private static int BenchWindowV12(string[] args)
    {
        if (args.Length < 3)
            return UsageError("bench-window-v12 expects <pack_dir> --hardware-context <HEX56>.");

        string packDir = Path.GetFullPath(args[1]);
        string? hardwareContext = null;
        int center = 0;
        int window = 5;

        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--center")
            {
                center = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                continue;
            }

            if (args[i] == "--window")
            {
                window = int.Parse(RequireValue(args, ref i), CultureInfo.InvariantCulture);
                continue;
            }

            return UsageError("Unknown bench-window-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (window <= 0 || window % 2 == 0)
            throw new InvalidOperationException("--window must be an odd positive number.");

        var manifest = ReadManifest(packDir);
        bool useObjectBlob = !string.IsNullOrWhiteSpace(manifest.ObjectBlob);
        string? objectBlobPath = null;
        if (useObjectBlob)
        {
            objectBlobPath = Path.Combine(packDir, manifest.ObjectBlob!);
            if (!File.Exists(objectBlobPath))
                throw new InvalidOperationException("objects.blob not found: " + objectBlobPath);
        }

        int radius = window / 2;
        int first = Math.Max(0, center - radius);
        int last = Math.Min(manifest.ChunkCount - 1, center + radius);
        var chunksByIndex = manifest.Chunks.ToDictionary(c => c.Index);
        byte[] hardwareContextBytes = LocalChunkCrypto.ParseHardwareContextV2(hardwareContext);
        string workDir = Path.Combine(packDir, ".bench-window-work-" + Guid.NewGuid().ToString("N"));
        if (Directory.Exists(workDir))
            Directory.Delete(workDir, recursive: true);
        Directory.CreateDirectory(workDir);

        var sw = Stopwatch.StartNew();
        long totalBlobBytes = 0;
        long totalPlainBytes = 0;
        try
        {
            using FileStream? objectBlob = useObjectBlob
                ? new FileStream(objectBlobPath!, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024 * 1024, FileOptions.RandomAccess)
                : null;

            for (int index = first; index <= last; index++)
            {
                MediaChunkInfo chunk = chunksByIndex[index];
                byte[] containerBytes;
                if (useObjectBlob)
                {
                    if (objectBlob is null || chunk.ObjectOffset is null || chunk.ObjectLength is null || chunk.ObjectLength <= 0)
                        throw new InvalidOperationException("Object-blob chunk has invalid offset metadata.");

                    containerBytes = ReadSliceBytes(objectBlob, chunk.ObjectOffset.Value, chunk.ObjectLength.Value);
                    totalBlobBytes += chunk.ObjectLength.Value;
                }
                else
                {
                    string chunkBlob = Path.Combine(packDir, chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
                    if (!File.Exists(chunkBlob))
                        throw new InvalidOperationException("Chunk blob not found: " + chunkBlob);

                    containerBytes = File.ReadAllBytes(chunkBlob);
                    totalBlobBytes += containerBytes.LongLength;
                }

                byte[] payload = LocalChunkCrypto.DecryptSinglePayload(
                    containerBytes,
                    chunk.BlobSha256,
                    chunk.PlainSha256,
                    hardwareContextBytes);

                totalPlainBytes += chunk.PlainBytes;
                Console.WriteLine("window_chunk_loaded: " + index.ToString(CultureInfo.InvariantCulture));
                CryptographicOperations.ZeroMemory(payload);
                CryptographicOperations.ZeroMemory(containerBytes);
            }
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
            CryptographicOperations.ZeroMemory(hardwareContextBytes);
        }

        sw.Stop();
        Console.WriteLine("OK: window loaded");
        Console.WriteLine("center: " + center.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("window_chunks: " + (last - first + 1).ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("blob_bytes: " + totalBlobBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("plain_real_bytes: " + totalPlainBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("elapsed_ms: " + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
        return 0;
    }

    private static int VerifyManifest(string[] args)
    {
        if (args.Length != 2)
            return UsageError("verify-manifest expects <pack_dir>.");

        string packDir = Path.GetFullPath(args[1]);
        var manifest = ReadManifest(packDir);

        long totalPlain = 0;
        long totalBlob = 0;
        foreach (var chunk in manifest.Chunks.OrderBy(c => c.Index))
        {
            string chunkBlob = Path.Combine(packDir, chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(chunkBlob))
                throw new InvalidOperationException("Missing chunk blob: " + chunk.RelativePath);

            string blobSha = HashFileHex(chunkBlob);
            if (!StringComparer.OrdinalIgnoreCase.Equals(blobSha, chunk.BlobSha256))
                throw new InvalidOperationException("Chunk blob hash mismatch: " + chunk.RelativePath);

            totalPlain += chunk.PlainBytes;
            totalBlob += new FileInfo(chunkBlob).Length;
        }

        if (totalPlain != manifest.OriginalBytes)
            throw new InvalidOperationException("Manifest plain byte total mismatch.");

        Console.WriteLine("OK: manifest verified");
        Console.WriteLine("pack_dir: " + packDir);
        Console.WriteLine("source_file_name: " + manifest.SourceFileName);
        Console.WriteLine("original_bytes: " + manifest.OriginalBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count: " + manifest.ChunkCount.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("total_blob_bytes: " + totalBlob.ToString(CultureInfo.InvariantCulture));
        return 0;
    }

    private static int BenchLookupCityV12(string[] args)
    {
        if (args.Length < 3)
            return UsageError("bench-lookup-city-v12 expects <pack_dir> --hardware-context <HEX56> --city <name>.");

        string packDir = Path.GetFullPath(args[1]);
        string? hardwareContext = null;
        string city = "Tilburg";

        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--city")
            {
                city = RequireValue(args, ref i).Trim();
                continue;
            }

            return UsageError("Unknown bench-lookup-city-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (string.IsNullOrWhiteSpace(city))
            throw new InvalidOperationException("Expected --city.");

        var manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("City index benchmark expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        byte[] hardwareContextBytes = LocalChunkCrypto.ParseHardwareContextV2(hardwareContext);
        byte[]? containerBytes = null;
        byte[]? payload = null;
        long? found = null;
        long blobBytes = 0;
        long payloadDataBytes = 0;

        var sw = Stopwatch.StartNew();
        try
        {
            containerBytes = ReadChunkContainerBytes(packDir, manifest, chunk);
            blobBytes = containerBytes.LongLength;
            payload = LocalChunkCrypto.DecryptSinglePayload(
                containerBytes,
                chunk.BlobSha256,
                chunk.PlainSha256,
                hardwareContextBytes);

            string text = Encoding.UTF8.GetString(payload);
            int paddingIndex = text.IndexOf("# VSEC_DATALENSE_INDEX_PADDING", StringComparison.Ordinal);
            string dataText = paddingIndex >= 0 ? text[..paddingIndex] : text;
            payloadDataBytes = Encoding.UTF8.GetByteCount(dataText);

            using var reader = new StringReader(dataText);
            _ = reader.ReadLine();
            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                if (fields.Length < 2)
                    continue;

                if (string.Equals(fields[0], city, StringComparison.OrdinalIgnoreCase)
                    && long.TryParse(fields[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out long count))
                {
                    found = count;
                    break;
                }
            }
        }
        finally
        {
            if (payload is not null)
                CryptographicOperations.ZeroMemory(payload);
            if (containerBytes is not null)
                CryptographicOperations.ZeroMemory(containerBytes);
            CryptographicOperations.ZeroMemory(hardwareContextBytes);
        }

        sw.Stop();
        if (found is null)
        {
            Console.WriteLine("REFUSED: city not found");
            Console.WriteLine("city: " + city);
            Console.WriteLine("elapsed_us: " + (sw.Elapsed.TotalMilliseconds * 1000.0).ToString("F0", CultureInfo.InvariantCulture));
            return 3;
        }

        Console.WriteLine("OK: city found");
        Console.WriteLine("city: " + city);
        Console.WriteLine("count: " + found.Value.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count: 1");
        Console.WriteLine("blob_bytes: " + blobBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("plain_real_bytes: " + chunk.PlainBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("payload_data_bytes: " + payloadDataBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("elapsed_us: " + (sw.Elapsed.TotalMilliseconds * 1000.0).ToString("F0", CultureInfo.InvariantCulture));
        Console.WriteLine("elapsed_ms: " + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
        return 0;
    }

    private static int BenchLookupCsvKeyV12(string[] args)
    {
        if (args.Length < 3)
            return UsageError("bench-lookup-csv-key-v12 expects <pack_dir> --hardware-context <HEX56> --key <value>.");

        string packDir = Path.GetFullPath(args[1]);
        string? hardwareContext = null;
        string? key = null;

        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--key")
            {
                key = RequireValue(args, ref i).Trim();
                continue;
            }

            return UsageError("Unknown bench-lookup-csv-key-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (string.IsNullOrWhiteSpace(key))
            throw new InvalidOperationException("Expected --key.");

        var manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("CSV key benchmark expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        byte[] hardwareContextBytes = LocalChunkCrypto.ParseHardwareContextV2(hardwareContext);
        byte[]? containerBytes = null;
        byte[]? payload = null;
        string[]? header = null;
        string[]? match = null;
        long blobBytes = 0;
        long payloadDataBytes = 0;

        var sw = Stopwatch.StartNew();
        try
        {
            containerBytes = ReadChunkContainerBytes(packDir, manifest, chunk);
            blobBytes = containerBytes.LongLength;
            payload = LocalChunkCrypto.DecryptSinglePayload(
                containerBytes,
                chunk.BlobSha256,
                chunk.PlainSha256,
                hardwareContextBytes);

            string text = Encoding.UTF8.GetString(payload);
            int paddingIndex = text.IndexOf("# VSEC_DATALENSE_INDEX_PADDING", StringComparison.Ordinal);
            string dataText = paddingIndex >= 0 ? text[..paddingIndex] : text;
            payloadDataBytes = Encoding.UTF8.GetByteCount(dataText);

            using var reader = new StringReader(dataText);
            string? headerLine = reader.ReadLine();
            if (!string.IsNullOrWhiteSpace(headerLine))
                header = SplitCsvLine(headerLine);

            string? line;
            while ((line = reader.ReadLine()) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;

                string[] fields = SplitCsvLine(line);
                if (fields.Length == 0)
                    continue;

                if (string.Equals(fields[0], key, StringComparison.OrdinalIgnoreCase))
                {
                    match = fields;
                    break;
                }
            }
        }
        finally
        {
            if (payload is not null)
                CryptographicOperations.ZeroMemory(payload);
            if (containerBytes is not null)
                CryptographicOperations.ZeroMemory(containerBytes);
            CryptographicOperations.ZeroMemory(hardwareContextBytes);
        }

        sw.Stop();
        if (match is null)
        {
            Console.WriteLine("REFUSED: key not found");
            Console.WriteLine("key: " + key);
            Console.WriteLine("elapsed_us: " + (sw.Elapsed.TotalMilliseconds * 1000.0).ToString("F0", CultureInfo.InvariantCulture));
            return 3;
        }

        Console.WriteLine("OK: csv key found");
        Console.WriteLine("key: " + key);
        Console.WriteLine("chunk_count: 1");
        Console.WriteLine("blob_bytes: " + blobBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("plain_real_bytes: " + chunk.PlainBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("payload_data_bytes: " + payloadDataBytes.ToString(CultureInfo.InvariantCulture));
        for (int i = 0; i < match.Length; i++)
        {
            string name = header is not null && i < header.Length && !string.IsNullOrWhiteSpace(header[i])
                ? header[i]
                : "field_" + i.ToString(CultureInfo.InvariantCulture);
            Console.WriteLine("value_" + name + ": " + match[i]);
        }

        Console.WriteLine("elapsed_us: " + (sw.Elapsed.TotalMilliseconds * 1000.0).ToString("F0", CultureInfo.InvariantCulture));
        Console.WriteLine("elapsed_ms: " + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
        return 0;
    }

    private static int BenchLookupCsvKeysV12(string[] args)
    {
        if (args.Length < 3)
            return UsageError("bench-lookup-csv-keys-v12 expects <pack_dir> --hardware-context <HEX56> --keys <a,b,c>.");

        string packDir = Path.GetFullPath(args[1]);
        string? hardwareContext = null;
        string? keysArg = null;

        for (int i = 2; i < args.Length; i++)
        {
            if (args[i] == "--hardware-context")
            {
                hardwareContext = RequireValue(args, ref i);
                continue;
            }

            if (args[i] == "--keys")
            {
                keysArg = RequireValue(args, ref i);
                continue;
            }

            return UsageError("Unknown bench-lookup-csv-keys-v12 arg: " + args[i]);
        }

        if (string.IsNullOrWhiteSpace(hardwareContext))
            throw new InvalidOperationException("Expected --hardware-context.");
        if (string.IsNullOrWhiteSpace(keysArg))
            throw new InvalidOperationException("Expected --keys.");

        string[] keys = keysArg.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (keys.Length == 0)
            throw new InvalidOperationException("--keys did not contain any keys.");

        var manifest = ReadManifest(packDir);
        if (manifest.ChunkCount != 1)
            throw new InvalidOperationException("CSV keys benchmark expects exactly one chunk.");

        MediaChunkInfo chunk = manifest.Chunks.Single();
        long totalBlobBytes = 0;
        long payloadDataBytes = 0;
        var results = new string?[keys.Length];

        var sw = Stopwatch.StartNew();
        Parallel.For(0, keys.Length, i =>
        {
            byte[] hardwareContextBytes = LocalChunkCrypto.ParseHardwareContextV2(hardwareContext);
            byte[]? containerBytes = null;
            byte[]? payload = null;
            try
            {
                containerBytes = ReadChunkContainerBytes(packDir, manifest, chunk);
                Interlocked.Add(ref totalBlobBytes, containerBytes.LongLength);
                payload = LocalChunkCrypto.DecryptSinglePayload(
                    containerBytes,
                    chunk.BlobSha256,
                    chunk.PlainSha256,
                    hardwareContextBytes);

                string text = Encoding.UTF8.GetString(payload);
                int paddingIndex = text.IndexOf("# VSEC_DATALENSE_INDEX_PADDING", StringComparison.Ordinal);
                string dataText = paddingIndex >= 0 ? text[..paddingIndex] : text;
                Interlocked.Exchange(ref payloadDataBytes, Encoding.UTF8.GetByteCount(dataText));

                using var reader = new StringReader(dataText);
                _ = reader.ReadLine();
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    if (line.Length == 0 || line[0] == '#')
                        continue;

                    string[] fields = SplitCsvLine(line);
                    if (fields.Length == 0)
                        continue;

                    if (string.Equals(fields[0], keys[i], StringComparison.OrdinalIgnoreCase))
                    {
                        results[i] = string.Join("|", fields);
                        break;
                    }
                }
            }
            finally
            {
                if (payload is not null)
                    CryptographicOperations.ZeroMemory(payload);
                if (containerBytes is not null)
                    CryptographicOperations.ZeroMemory(containerBytes);
                CryptographicOperations.ZeroMemory(hardwareContextBytes);
            }
        });
        sw.Stop();

        int found = results.Count(static result => result is not null);
        Console.WriteLine("OK: csv keys benchmark complete");
        Console.WriteLine("query_count: " + keys.Length.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("found_count: " + found.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("chunk_count_per_query: 1");
        Console.WriteLine("blob_bytes_per_query: " + chunk.BlobBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("total_blob_bytes: " + totalBlobBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("plain_real_bytes_per_query: " + chunk.PlainBytes.ToString(CultureInfo.InvariantCulture));
        Console.WriteLine("payload_data_bytes: " + payloadDataBytes.ToString(CultureInfo.InvariantCulture));
        for (int i = 0; i < keys.Length; i++)
            Console.WriteLine("result_" + keys[i] + ": " + (results[i] ?? "NOT_FOUND"));
        Console.WriteLine("elapsed_us: " + (sw.Elapsed.TotalMilliseconds * 1000.0).ToString("F0", CultureInfo.InvariantCulture));
        Console.WriteLine("elapsed_ms: " + sw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
        return found == keys.Length ? 0 : 3;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  Vsec.MediaChunkPack pack-v12 <source_file> <output_pack_dir> --hardware-context <HEX56> [--chunk-mb 128] [--builder <Phase5.ContainerBuilder.dll>]");
        Console.WriteLine("  Vsec.MediaChunkPack pack-fast-v12 <source_file> <output_pack_dir> --hardware-context <HEX56> [--chunk-mb 80]");
        Console.WriteLine("  Vsec.MediaChunkPack pack-blob-v12 <source_file> <output_pack_dir> --hardware-context <HEX56> [--chunk-mb 80] [--builder <Phase5.ContainerBuilder.dll>]");
        Console.WriteLine("  Vsec.MediaChunkPack restore-v12 <pack_dir> <output_file> --hardware-context <HEX56> [--overwrite] [--builder <Phase5.ContainerBuilder.dll>]");
        Console.WriteLine("  Vsec.MediaChunkPack bench-window-v12 <pack_dir> --hardware-context <HEX56> [--center 0] [--window 5] [--builder <Phase5.ContainerBuilder.dll>]");
        Console.WriteLine("  Vsec.MediaChunkPack bench-lookup-city-v12 <pack_dir> --hardware-context <HEX56> [--city Tilburg]");
        Console.WriteLine("  Vsec.MediaChunkPack bench-lookup-csv-key-v12 <pack_dir> --hardware-context <HEX56> --key <value>");
        Console.WriteLine("  Vsec.MediaChunkPack bench-lookup-csv-keys-v12 <pack_dir> --hardware-context <HEX56> --keys <a,b,c>");
        Console.WriteLine("  Vsec.MediaChunkPack verify-manifest <pack_dir>");
    }

    private static int UsageError(string message)
    {
        Console.Error.WriteLine("ERROR: " + message);
        PrintUsage();
        return 1;
    }

    private static string RequireValue(string[] args, ref int index)
    {
        if (index + 1 >= args.Length)
            throw new InvalidOperationException("Missing value for " + args[index] + ".");
        return args[++index];
    }

    private static string ResolveBuilder(string? builderDll)
    {
        if (!string.IsNullOrWhiteSpace(builderDll))
        {
            string explicitPath = Path.GetFullPath(builderDll);
            if (!File.Exists(explicitPath))
                throw new InvalidOperationException("Builder does not exist: " + explicitPath);
            return explicitPath;
        }

        string baseDir = AppContext.BaseDirectory;
        string candidate = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", "Phase5.ContainerBuilder", "bin", "Debug", "net8.0", "Phase5.ContainerBuilder.dll"));
        if (File.Exists(candidate))
            return candidate;

        throw new InvalidOperationException("Could not find Phase5.ContainerBuilder.dll. Pass --builder.");
    }

    private static void EnsureCleanOrEmptyDirectory(string path)
    {
        if (!Directory.Exists(path))
        {
            Directory.CreateDirectory(path);
            return;
        }

        if (Directory.EnumerateFileSystemEntries(path).Any())
            throw new InvalidOperationException("Output pack directory exists and is not empty.");
    }

    private static void CopyExactly(Stream input, Stream output, long bytesToCopy, byte[] buffer)
    {
        long remaining = bytesToCopy;
        while (remaining > 0)
        {
            int requested = (int)Math.Min(buffer.Length, remaining);
            int read = input.Read(buffer, 0, requested);
            if (read <= 0)
                throw new EndOfStreamException("Source ended early.");
            output.Write(buffer, 0, read);
            remaining -= read;
        }
    }

    private static byte[] ReadChunkPayload(
        Stream input,
        long bytesToRead,
        byte[] buffer,
        IncrementalHash sourceHasher)
    {
        if (bytesToRead < 0 || bytesToRead > int.MaxValue)
            throw new InvalidOperationException("Chunk size is out of supported range.");

        byte[] payload = new byte[(int)bytesToRead];
        int offset = 0;
        long remaining = bytesToRead;
        while (remaining > 0)
        {
            int requested = (int)Math.Min(buffer.Length, remaining);
            int read = input.Read(buffer, 0, requested);
            if (read <= 0)
                throw new EndOfStreamException("Source ended early.");

            Buffer.BlockCopy(buffer, 0, payload, offset, read);
            sourceHasher.AppendData(buffer, 0, read);
            offset += read;
            remaining -= read;
        }

        return payload;
    }

    private static void WriteZeroPadding(Stream output, long bytesToWrite, byte[] buffer)
    {
        if (bytesToWrite <= 0)
            return;

        Array.Clear(buffer);
        long remaining = bytesToWrite;
        while (remaining > 0)
        {
            int take = (int)Math.Min(buffer.Length, remaining);
            output.Write(buffer, 0, take);
            remaining -= take;
        }
    }

    private static void CopySlice(FileStream source, string targetPath, long offset, long length)
    {
        source.Position = offset;
        byte[] buffer = new byte[16 * 1024 * 1024];
        long remaining = length;
        using var target = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, buffer.Length, FileOptions.SequentialScan);
        while (remaining > 0)
        {
            int requested = (int)Math.Min(buffer.Length, remaining);
            int read = source.Read(buffer, 0, requested);
            if (read <= 0)
                throw new EndOfStreamException("objects.blob ended early.");
            target.Write(buffer, 0, read);
            remaining -= read;
        }
    }

    private static byte[] ReadSliceBytes(FileStream source, long offset, long length)
    {
        if (length > int.MaxValue)
            throw new InvalidOperationException("Object slice too large for this benchmark.");

        source.Position = offset;
        byte[] result = new byte[length];
        int total = 0;
        while (total < result.Length)
        {
            int read = source.Read(result, total, result.Length - total);
            if (read <= 0)
                throw new EndOfStreamException("objects.blob ended early.");
            total += read;
        }

        return result;
    }

    private static void Shuffle<T>(IList<T> items)
    {
        for (int i = items.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (items[i], items[j]) = (items[j], items[i]);
        }
    }

    private static void RunDotnet(string dllPath, params string[] args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add(dllPath);
        foreach (string arg in args)
            psi.ArgumentList.Add(arg);

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Could not start dotnet.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();

        if (process.ExitCode != 0)
            throw new InvalidOperationException("dotnet builder failed: " + stderr.Trim() + " " + stdout.Trim());
    }

    private static string HashFileHex(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 16 * 1024 * 1024, FileOptions.SequentialScan);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static string ToLowerHex(byte[] bytes)
    {
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static string Sha256Hex(string text)
    {
        return Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
    }

    private static string CreateOpaqueBlobFileName(HashSet<string> existingNames)
    {
        while (true)
        {
            string fileName = ToLowerHex(RandomNumberGenerator.GetBytes(16)) + ".blob";
            if (existingNames.Add(fileName))
                return fileName;
        }
    }

    private static MediaPackManifest ReadManifest(string packDir)
    {
        string manifestPath = Path.Combine(packDir, "vsecmedia-manifest.json");
        if (!File.Exists(manifestPath))
            throw new InvalidOperationException("Manifest not found: " + manifestPath);

        var manifest = JsonSerializer.Deserialize<MediaPackManifest>(File.ReadAllText(manifestPath), JsonOptions);
        if (manifest == null)
            throw new InvalidOperationException("Manifest parse failed.");
        if (manifest.Chunks.Count != manifest.ChunkCount)
            throw new InvalidOperationException("Manifest chunk count mismatch.");
        return manifest;
    }

    private static byte[] ReadChunkContainerBytes(string packDir, MediaPackManifest manifest, MediaChunkInfo chunk)
    {
        if (!string.IsNullOrWhiteSpace(manifest.ObjectBlob))
        {
            if (chunk.ObjectOffset is null || chunk.ObjectLength is null || chunk.ObjectLength <= 0)
                throw new InvalidOperationException("Object-blob chunk has invalid offset metadata.");

            string objectBlobPath = Path.Combine(packDir, manifest.ObjectBlob);
            using var objectBlob = new FileStream(objectBlobPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.RandomAccess);
            return ReadSliceBytes(objectBlob, chunk.ObjectOffset.Value, chunk.ObjectLength.Value);
        }

        string chunkBlob = Path.Combine(packDir, chunk.RelativePath.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(chunkBlob))
            throw new InvalidOperationException("Chunk blob not found: " + chunkBlob);

        return File.ReadAllBytes(chunkBlob);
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

    // Product-key patch: vsecmedia-manifest.blob in the same V12 container as the chunks, holding the manifest JSON
    // padded with spaces to a multiple of 2,048 bytes; the patched VsecIndexPackReader reads it with the same context.
    private static void WriteSealedManifest(string packDir, MediaPackManifest manifest, byte[] hardwareContext)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        int length = Math.Max(2048, (json.Length + 2047) / 2048 * 2048);
        byte[] padded = new byte[length];
        Buffer.BlockCopy(json, 0, padded, 0, json.Length);
        padded.AsSpan(json.Length).Fill((byte)' ');
        CryptographicOperations.ZeroMemory(json);
        try
        {
            File.WriteAllBytes(Path.Combine(packDir, "vsecmedia-manifest.blob"), FastV12Container.BuildSinglePayload(padded, hardwareContext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private static void WriteManifest(string packDir, MediaPackManifest manifest)
    {
        string manifestPath = Path.Combine(packDir, "vsecmedia-manifest.json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(manifest, JsonOptions));
    }
}

internal sealed class MediaPackManifest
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
    public long ChunkBytes { get; set; }

    [JsonPropertyName("chunk_count")]
    public int ChunkCount { get; set; }

    [JsonPropertyName("created_utc")]
    public string CreatedUtc { get; set; } = "";

    [JsonPropertyName("hardware_context_sha256")]
    public string? HardwareContextSha256 { get; set; } = "";

    [JsonPropertyName("pack_id")]
    public string? PackId { get; set; }

    [JsonPropertyName("restore_mode")]
    public string RestoreMode { get; set; } = "";

    [JsonPropertyName("object_blob")]
    public string? ObjectBlob { get; set; }

    [JsonPropertyName("chunks")]
    public List<MediaChunkInfo> Chunks { get; set; } = new();
}

internal sealed class MediaChunkInfo
{
    [JsonPropertyName("index")]
    public int Index { get; set; }

    [JsonPropertyName("relative_path")]
    public string RelativePath { get; set; } = "";

    [JsonPropertyName("plain_bytes")]
    public long PlainBytes { get; set; }

    [JsonPropertyName("plain_sha256")]
    public string PlainSha256 { get; set; } = "";

    [JsonPropertyName("blob_bytes")]
    public long BlobBytes { get; set; }

    [JsonPropertyName("blob_sha256")]
    public string BlobSha256 { get; set; } = "";

    [JsonPropertyName("object_offset")]
    public long? ObjectOffset { get; set; }

    [JsonPropertyName("object_length")]
    public long? ObjectLength { get; set; }
}

internal static class FastV12Container
{
    private const string InfoLabel = "VSEC_VAULT_V2";
    private const int HeaderLen = 128;
    private const uint VersionV12 = 3;
    private const int NonceLen = 12;
    private const int TagLen = 16;

    private static readonly byte[] MagicBinary16 =
    [
        0x93, 0xA7, 0xF1, 0xC2,
        0x4D, 0x88, 0xE3, 0x11,
        0x7A, 0x5C, 0xB9, 0x02,
        0xD4, 0x6F, 0x21, 0x8E
    ];

    public static byte[] BuildSinglePayload(byte[] payload, byte[] hardwareContext)
    {
        if (payload.Length == 0)
            throw new InvalidOperationException("Empty media chunks are not supported.");
        if (hardwareContext.Length != 28)
            throw new InvalidOperationException("hardware_context_v2 must be exactly 28 bytes.");

        byte[] innerPlain = BuildSinglePayloadInner(payload);
        byte[] saltRoot = RandomNumberGenerator.GetBytes(32);
        byte[] key = HkdfSha256(saltRoot, hardwareContext, InfoLabel, 32);

        byte[] zeroAd = new byte[32];
        byte[] ctA = AesGcmEncrypt(key, innerPlain, zeroAd);
        byte[] adRoot = SHA256.HashData(ctA);
        CryptographicOperations.ZeroMemory(ctA);

        byte[] ctB = AesGcmEncrypt(key, innerPlain, adRoot);
        byte[] outerRoot = SHA256.HashData(ctB);
        byte[] header = BuildHeader((ulong)ctB.Length, saltRoot, adRoot, outerRoot);

        byte[] containerBytes = new byte[HeaderLen + ctB.Length];
        Buffer.BlockCopy(header, 0, containerBytes, 0, HeaderLen);
        Buffer.BlockCopy(ctB, 0, containerBytes, HeaderLen, ctB.Length);

        CryptographicOperations.ZeroMemory(innerPlain);
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(ctB);
        return containerBytes;
    }

    private static byte[] BuildSinglePayloadInner(byte[] payload)
    {
        byte[] entryId = SHA256.HashData(Encoding.ASCII.GetBytes("ENTRY_ID|payload.bin"));
        byte[] sha = SHA256.HashData(payload);
        byte[] path = Encoding.ASCII.GetBytes("payload.bin");

        using var ms = new MemoryStream(12 + 32 + 32 + 4 + path.Length + 8 + payload.Length);
        WriteAscii(ms, "INNR");
        WriteU32LE(ms, 1);
        WriteU32LE(ms, 1);
        ms.Write(entryId);
        ms.Write(sha);
        WriteU32LE(ms, (uint)path.Length);
        ms.Write(path);
        WriteU64LE(ms, (ulong)payload.Length);
        ms.Write(payload);
        return ms.ToArray();
    }

    private static byte[] BuildHeader(ulong ciphertextLen, byte[] saltRoot, byte[] adRoot, byte[] outerRoot)
    {
        byte[] header = new byte[HeaderLen];
        Buffer.BlockCopy(MagicBinary16, 0, header, 0, 16);
        WriteU32LE(header, 16, VersionV12);
        WriteU64LE(header, 20, ciphertextLen);
        Buffer.BlockCopy(saltRoot, 0, header, 28, 32);
        Buffer.BlockCopy(adRoot, 0, header, 60, 32);
        Buffer.BlockCopy(outerRoot, 0, header, 92, 32);
        WriteU32LE(header, 124, 0);
        return header;
    }

    private static byte[] AesGcmEncrypt(byte[] key32, byte[] plaintext, byte[] associatedData)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLen);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagLen];
        using (var gcm = new AesGcm(key32, TagLen))
        {
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        }

        byte[] output = new byte[NonceLen + TagLen + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, output, 0, NonceLen);
        Buffer.BlockCopy(tag, 0, output, NonceLen, TagLen);
        Buffer.BlockCopy(ciphertext, 0, output, NonceLen + TagLen, ciphertext.Length);
        CryptographicOperations.ZeroMemory(ciphertext);
        return output;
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

    private static void WriteAscii(Stream stream, string value)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(value);
        stream.Write(bytes);
    }

    private static void WriteU32LE(Stream stream, uint value)
    {
        byte[] bytes = new byte[4];
        WriteU32LE(bytes, 0, value);
        stream.Write(bytes);
    }

    private static void WriteU64LE(Stream stream, ulong value)
    {
        byte[] bytes = new byte[8];
        WriteU64LE(bytes, 0, value);
        stream.Write(bytes);
    }

    private static void WriteU32LE(byte[] buffer, int offset, uint value)
    {
        buffer[offset + 0] = (byte)(value & 0xFF);
        buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
        buffer[offset + 2] = (byte)((value >> 16) & 0xFF);
        buffer[offset + 3] = (byte)((value >> 24) & 0xFF);
    }

    private static void WriteU64LE(byte[] buffer, int offset, ulong value)
    {
        buffer[offset + 0] = (byte)(value & 0xFF);
        buffer[offset + 1] = (byte)((value >> 8) & 0xFF);
        buffer[offset + 2] = (byte)((value >> 16) & 0xFF);
        buffer[offset + 3] = (byte)((value >> 24) & 0xFF);
        buffer[offset + 4] = (byte)((value >> 32) & 0xFF);
        buffer[offset + 5] = (byte)((value >> 40) & 0xFF);
        buffer[offset + 6] = (byte)((value >> 48) & 0xFF);
        buffer[offset + 7] = (byte)((value >> 56) & 0xFF);
    }
}

internal static class LocalChunkCrypto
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
            throw new InvalidOperationException("Lineage-bound VSEC chunks are not supported by this benchmark.");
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
}
