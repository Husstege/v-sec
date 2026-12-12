using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static ProbeConstants;

if (args.Length < 3)
    throw new InvalidOperationException("Usage: O2DeadIndexFileProbe <blobPath> <outputRoot> <keyCount> [negativeQueryCount]");

string blobPath = Path.GetFullPath(args[0]);
string outputRoot = Path.GetFullPath(args[1]);
int keyCount = int.Parse(args[2], CultureInfo.InvariantCulture);
int negativeQueryCount = args.Length >= 4 ? int.Parse(args[3], CultureInfo.InvariantCulture) : 50_000;
Directory.CreateDirectory(outputRoot);

byte[] dialectKey = SHA256.HashData(Encoding.UTF8.GetBytes("O2 dead-index prototype dialect key - not VSEC canon"));
using SafeFileHandle handle = File.OpenHandle(blobPath, FileMode.Open, FileAccess.Read, FileShare.Read);
byte[] header = new byte[HeaderBytes];
RandomAccess.Read(handle, header, 0);
int bucketCount = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(16, 4));
byte[] salt = header.AsSpan(32, 16).ToArray();

string[] presentKeys = Enumerable.Range(0, Math.Min(10_000, keyCount))
    .Select(i => "cust_" + i.ToString("D8", CultureInfo.InvariantCulture))
    .ToArray();
string[] absentKeys = Enumerable.Range(0, negativeQueryCount)
    .Select(i => "absent_" + (90_000_000 + i).ToString("D8", CultureInfo.InvariantCulture))
    .ToArray();

var index = new FileBackedDeadIndex(handle, dialectKey, salt, bucketCount);
_ = index.TryLookup(absentKeys[0], out _);

TimingResult negative = Time(index, absentKeys, expectPresent: false);
TimingResult positive = Time(index, presentKeys, expectPresent: true);
StreamingBlobStats stats = StreamingBlobStats.From(blobPath);
BucketDistinguisherStats distinguisher = BucketDistinguisherStats.From(handle, dialectKey, keyCount, bucketCount, salt);

string jsonPath = Path.Combine(outputRoot, "o2_dead_index_file_probe_results.json");
string mdPath = Path.Combine(outputRoot, "O2_DEAD_INDEX_FILE_PROBE_REPORT.md");

var result = new
{
    test = "O2 dead-index file-backed probe",
    created_local = DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture),
    blob_path = blobPath,
    output_root = outputRoot,
    key_count = keyCount,
    negative_query_count = negativeQueryCount,
    bucket_count = bucketCount,
    bytes = new FileInfo(blobPath).Length,
    bytes_touched_per_probe = BytesPerBucket,
    streaming_entropy_cipher_region = stats.Entropy,
    streaming_zlib_ratio_cipher_region = stats.ZlibRatio,
    distinct_byte_values = stats.DistinctByteValues,
    empty_vs_filled_bucket_distinguisher = distinguisher,
    negative,
    positive
};

File.WriteAllText(jsonPath, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
File.WriteAllText(mdPath, BuildMarkdown(blobPath, keyCount, negativeQueryCount, bucketCount, new FileInfo(blobPath).Length, negative, positive, stats, distinguisher), Encoding.UTF8);

Console.WriteLine("File-backed dead-index probe");
Console.WriteLine("Blob=" + blobPath);
Console.WriteLine("Keys=" + keyCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Negative false positives=" + negative.FalsePositiveCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Negative avg us=" + negative.AverageMicroseconds.ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Negative p95 us=" + negative.P95Microseconds.ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Bytes touched/probe=" + BytesPerBucket.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Wrote " + mdPath);

static TimingResult Time(FileBackedDeadIndex index, IReadOnlyList<string> keys, bool expectPresent)
{
    long[] ticks = new long[keys.Count];
    int present = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    var sw = new Stopwatch();
    for (int i = 0; i < keys.Count; i++)
    {
        sw.Restart();
        bool hit = index.TryLookup(keys[i], out _);
        sw.Stop();
        ticks[i] = sw.ElapsedTicks;
        if (hit)
            present++;
        if (!expectPresent && hit)
            falsePositive++;
        if (expectPresent && !hit)
            falseNegative++;
    }

    return TimingResult.Create(ticks, present, falsePositive, falseNegative);
}

static string BuildMarkdown(
    string blobPath,
    int keyCount,
    int negativeQueryCount,
    int bucketCount,
    long bytes,
    TimingResult negative,
    TimingResult positive,
    StreamingBlobStats stats,
    BucketDistinguisherStats distinguisher)
{
    var sb = new StringBuilder();
    sb.AppendLine("# O2 dead-index file-backed probe");
    sb.AppendLine();
    sb.AppendLine("- Date: " + DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture));
    sb.AppendLine("- Blob: `" + blobPath + "`");
    sb.AppendLine("- Keys: " + keyCount.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Negative queries: " + negativeQueryCount.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Buckets: " + bucketCount.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Footprint: " + bytes.ToString(CultureInfo.InvariantCulture) + " bytes.");
    sb.AppendLine("- Bytes touched per probe: " + BytesPerBucket.ToString(CultureInfo.InvariantCulture) + " bytes.");
    sb.AppendLine();
    sb.AppendLine("| query type | avg us | p50 us | p95 us | hits | false positives | false negatives |");
    sb.AppendLine("|---|---:|---:|---:|---:|---:|---:|");
    AppendRow(sb, "negative", negative);
    AppendRow(sb, "positive", positive);
    sb.AppendLine();
    sb.AppendLine("## At-rest");
    sb.AppendLine();
    sb.AppendLine("- Streaming entropy: " + stats.Entropy.ToString("F6", CultureInfo.InvariantCulture) + " bits/byte.");
    sb.AppendLine("- Streaming zlib ratio: " + stats.ZlibRatio.ToString("F6", CultureInfo.InvariantCulture) + ".");
    sb.AppendLine("- Distinct byte values: " + stats.DistinctByteValues.ToString(CultureInfo.InvariantCulture) + "/256.");
    sb.AppendLine("- Empty-vs-filled max AUC: " + distinguisher.MaxAuc.ToString("F4", CultureInfo.InvariantCulture) + ".");
    return sb.ToString();
}

static void AppendRow(StringBuilder sb, string type, TimingResult timing)
{
    sb.Append("| ")
        .Append(type)
        .Append(" | ")
        .Append(timing.AverageMicroseconds.ToString("F3", CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(timing.P50Microseconds.ToString("F3", CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(timing.P95Microseconds.ToString("F3", CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(timing.PresentCount.ToString(CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(timing.FalsePositiveCount.ToString(CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(timing.FalseNegativeCount.ToString(CultureInfo.InvariantCulture))
        .AppendLine(" |");
}

sealed class FileBackedDeadIndex
{
    private readonly SafeFileHandle _handle;
    private readonly byte[] _dialectKey;
    private readonly byte[] _salt;
    private readonly int _bucketCount;
    private readonly AesGcm _aes;
    private readonly byte[] _bucketBuffer = new byte[BytesPerBucket];
    private readonly byte[] _plainBuffer = new byte[BucketPlainBytes];

    public FileBackedDeadIndex(SafeFileHandle handle, byte[] dialectKey, byte[] salt, int bucketCount)
    {
        _handle = handle;
        _dialectKey = dialectKey;
        _salt = salt;
        _bucketCount = bucketCount;
        _aes = new AesGcm(_dialectKey, AesTagBytes);
    }

    public bool TryLookup(string key, out uint pointer)
    {
        Span<byte> token = stackalloc byte[32];
        DeadIndexHelpers.ComputeToken(_dialectKey, key, token);
        int bucket = DeadIndexHelpers.BucketFromToken(token, _bucketCount);
        long offset = HeaderBytes + (long)bucket * BytesPerBucket;
        RandomAccess.Read(_handle, _bucketBuffer, offset);

        Span<byte> nonce = stackalloc byte[12];
        DeadIndexHelpers.FillNonce(_salt, bucket, nonce);
        _aes.Decrypt(
            nonce,
            _bucketBuffer.AsSpan(0, BucketPlainBytes),
            _bucketBuffer.AsSpan(BucketPlainBytes, AesTagBytes),
            _plainBuffer);

        int count = Math.Min((int)_plainBuffer[0], SlotsPerBucket);
        for (int slot = 0; slot < count; slot++)
        {
            int entryOffset = 1 + slot * EntryBytes;
            if (!_plainBuffer.AsSpan(entryOffset, VerifierBytes).SequenceEqual(token[..VerifierBytes]))
                continue;

            pointer = BinaryPrimitives.ReadUInt32LittleEndian(_plainBuffer.AsSpan(entryOffset + VerifierBytes, PointerBytes));
            return true;
        }

        pointer = 0;
        return false;
    }
}

static class DeadIndexHelpers
{
    public static void ComputeToken(byte[] dialectKey, string key, Span<byte> destination)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes("lookup|" + key);
        HMACSHA256.HashData(dialectKey, keyBytes, destination);
        CryptographicOperations.ZeroMemory(keyBytes);
    }

    public static int BucketFromToken(ReadOnlySpan<byte> token, int bucketCount)
    {
        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(token[..8]);
        return (int)(value & (ulong)(bucketCount - 1));
    }

    public static void FillNonce(ReadOnlySpan<byte> salt, int bucket, Span<byte> nonce)
    {
        salt[..4].CopyTo(nonce[..4]);
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..12], (ulong)bucket);
    }
}

sealed record TimingResult(
    int QueryCount,
    double AverageMicroseconds,
    double P50Microseconds,
    double P95Microseconds,
    int PresentCount,
    int FalsePositiveCount,
    int FalseNegativeCount)
{
    public static TimingResult Create(long[] ticks, int presentCount, int falsePositiveCount, int falseNegativeCount)
    {
        Array.Sort(ticks);
        double tickMicros = 1_000_000.0 / Stopwatch.Frequency;
        return new TimingResult(
            ticks.Length,
            ticks.Average() * tickMicros,
            ticks[ticks.Length / 2] * tickMicros,
            ticks[(int)Math.Min(ticks.Length - 1, Math.Ceiling(ticks.Length * 0.95) - 1)] * tickMicros,
            presentCount,
            falsePositiveCount,
            falseNegativeCount);
    }
}

sealed record StreamingBlobStats(double Entropy, double ZlibRatio, int DistinctByteValues)
{
    public static StreamingBlobStats From(string path)
    {
        long[] counts = new long[256];
        long total = 0;
        using var compressed = new MemoryStream();
        using (var z = new ZLibStream(compressed, CompressionLevel.SmallestSize, leaveOpen: true))
        using (var fs = File.OpenRead(path))
        {
            fs.Position = HeaderBytes;
            byte[] buffer = new byte[1024 * 1024];
            int read;
            while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                z.Write(buffer, 0, read);
                for (int i = 0; i < read; i++)
                    counts[buffer[i]]++;
                total += read;
            }
        }

        double entropy = 0d;
        foreach (long count in counts)
        {
            if (count == 0)
                continue;
            double p = (double)count / total;
            entropy -= p * Math.Log2(p);
        }

        return new StreamingBlobStats(entropy, (double)compressed.Length / total, counts.Count(c => c > 0));
    }
}

sealed record BucketDistinguisherStats(int EmptyBucketSamples, int FilledBucketSamples, double MaxAuc)
{
    public static BucketDistinguisherStats From(SafeFileHandle handle, byte[] dialectKey, int keyCount, int bucketCount, byte[] salt)
    {
        bool[] filled = new bool[bucketCount];
        Span<byte> token = stackalloc byte[32];
        for (int i = 0; i < keyCount; i++)
        {
            DeadIndexHelpers.ComputeToken(dialectKey, "cust_" + i.ToString("D8", CultureInfo.InvariantCulture), token);
            filled[DeadIndexHelpers.BucketFromToken(token, bucketCount)] = true;
        }

        var emptyScores = new List<double>(20_000);
        var filledScores = new List<double>(20_000);
        byte[] bucketBytes = new byte[BytesPerBucket];
        for (int bucket = 0; bucket < bucketCount && (emptyScores.Count < 20_000 || filledScores.Count < 20_000); bucket++)
        {
            bool isFilled = filled[bucket];
            if (isFilled && filledScores.Count >= 20_000)
                continue;
            if (!isFilled && emptyScores.Count >= 20_000)
                continue;

            RandomAccess.Read(handle, bucketBytes, HeaderBytes + (long)bucket * BytesPerBucket);
            double score = MeanByte(bucketBytes);
            if (isFilled)
                filledScores.Add(score);
            else
                emptyScores.Add(score);
        }

        double auc = Auc(emptyScores.ToArray(), filledScores.ToArray());
        return new BucketDistinguisherStats(emptyScores.Count, filledScores.Count, Math.Max(auc, 1d - auc));
    }

    private static double MeanByte(byte[] bytes) => bytes.Average(value => (double)value);

    private static double Auc(double[] negativeClass, double[] positiveClass)
    {
        if (negativeClass.Length == 0 || positiveClass.Length == 0)
            return 0.5d;
        var values = new List<(double Value, int Label)>(negativeClass.Length + positiveClass.Length);
        values.AddRange(negativeClass.Select(v => (v, 0)));
        values.AddRange(positiveClass.Select(v => (v, 1)));
        values.Sort((a, b) => a.Value.CompareTo(b.Value));
        double rank = 1d;
        double posRankSum = 0d;
        for (int i = 0; i < values.Count; i++)
        {
            if (values[i].Label == 1)
                posRankSum += rank;
            rank++;
        }
        double p = positiveClass.Length;
        double n = negativeClass.Length;
        return (posRankSum - p * (p + 1d) / 2d) / (p * n);
    }
}

static class ProbeConstants
{
    public const int VerifierBytes = 16;
    public const int PointerBytes = 4;
    public const int EntryBytes = VerifierBytes + PointerBytes;
    public const int SlotsPerBucket = 8;
    public const int BucketPlainBytes = 192;
    public const int AesTagBytes = 16;
    public const int HeaderBytes = 64;
    public const int BytesPerBucket = BucketPlainBytes + AesTagBytes;
}
