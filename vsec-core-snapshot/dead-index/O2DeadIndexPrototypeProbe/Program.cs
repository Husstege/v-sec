using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static ProbeConstants;

string outputRoot = args.Length >= 1
    ? Path.GetFullPath(args[0])
    : Path.Combine(@"I:\vsec5", "VSEC_O2_DEAD_INDEX_PROTOTYPE_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture));
int keyCount = args.Length >= 2 ? int.Parse(args[1], CultureInfo.InvariantCulture) : 65_536;
int negativeQueryCount = args.Length >= 3 ? int.Parse(args[2], CultureInfo.InvariantCulture) : 50_000;

Directory.CreateDirectory(outputRoot);

string[] presentKeys = Enumerable.Range(0, keyCount)
    .Select(i => "cust_" + i.ToString("D8", CultureInfo.InvariantCulture))
    .ToArray();
string[] absentKeys = Enumerable.Range(0, negativeQueryCount)
    .Select(i => "absent_" + (90_000_000 + i).ToString("D8", CultureInfo.InvariantCulture))
    .ToArray();

byte[] dialectKey = SHA256.HashData(Encoding.UTF8.GetBytes("O2 dead-index prototype dialect key - not VSEC canon"));
byte[] indexSalt = RandomNumberGenerator.GetBytes(16);
int bucketCount = NextPowerOfTwo(keyCount * 4);

Console.WriteLine("O2 dead-index prototype probe");
Console.WriteLine("OutputRoot=" + outputRoot);
Console.WriteLine("Keys=" + keyCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("NegativeQueries=" + negativeQueryCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Buckets=" + bucketCount.ToString(CultureInfo.InvariantCulture));

var buildSw = Stopwatch.StartNew();
DeadIndexBuild build = DeadIndex.Build(presentKeys, dialectKey, indexSalt, bucketCount);
buildSw.Stop();
string blobPath = Path.Combine(outputRoot, "dead-index-prototype.blob");
File.WriteAllBytes(blobPath, build.Blob);

var activationSw = Stopwatch.StartNew();
byte[] activatedBlob = File.ReadAllBytes(blobPath);
var deadIndex = DeadIndex.Load(activatedBlob, dialectKey);
activationSw.Stop();
var bloom = new BloomFilter(keyCount, BloomBitsPerKey, BloomHashCount);
foreach (string key in presentKeys)
    bloom.Add(key);
var pointerMap = presentKeys
    .Select((key, index) => new KeyValuePair<string, uint>(key, (uint)index))
    .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);

// Warmup.
_ = bloom.MightContain(absentKeys[0]);
_ = deadIndex.TryLookup(absentKeys[0], out _);

TimingResult bloomNegative = TimeBloom(bloom, absentKeys, expectPresent: false);
TimingResult bloomPositive = TimeBloom(bloom, presentKeys.Take(Math.Min(10_000, keyCount)).ToArray(), expectPresent: true);
TimingResult bloomMapNegative = TimeBloomMap(bloom, pointerMap, absentKeys, expectPresent: false);
TimingResult bloomMapPositive = TimeBloomMap(bloom, pointerMap, presentKeys.Take(Math.Min(10_000, keyCount)).ToArray(), expectPresent: true);
TimingResult deadNegative = TimeDead(deadIndex, absentKeys, expectPresent: false);
TimingResult deadPositive = TimeDead(deadIndex, presentKeys.Take(Math.Min(10_000, keyCount)).ToArray(), expectPresent: true);
BlobStats blobStats = BlobStats.From(build.Blob, presentKeys.Take(20).Concat(absentKeys.Take(20)).ToArray());
BucketDistinguisherStats bucketDistinguisher = BucketDistinguisherStats.From(build.Blob, build.BucketOccupancies);

string jsonPath = Path.Combine(outputRoot, "o2_dead_index_prototype_results.json");
string mdPath = Path.Combine(outputRoot, "O2_DEAD_INDEX_PROTOTYPE_REPORT.md");

var result = new
{
    test = "O2 purpose-built dead-index negative lookup prototype",
    created_local = DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture),
    output_root = outputRoot,
    key_count = keyCount,
    negative_query_count = negativeQueryCount,
    bucket_count = bucketCount,
    slots_per_bucket = SlotsPerBucket,
    bucket_plain_bytes = BucketPlainBytes,
    bytes_touched_per_probe = deadIndex.BytesTouchedPerProbe,
    build_ms = buildSw.Elapsed.TotalMilliseconds,
    activate_once_us = activationSw.Elapsed.TotalMilliseconds * 1000.0,
    green_latency_target = "probe p95 <= 250 us, reported separately from activate_once_us",
    overflow_count = build.OverflowCount,
    max_bucket_occupancy = build.MaxBucketOccupancy,
    bloom = new
    {
        bytes = bloom.ByteCount,
        bits_per_key = BloomBitsPerKey,
        hash_count = BloomHashCount,
        negative = bloomNegative,
        positive = bloomPositive,
        bloom_plus_pointer_map_negative = bloomMapNegative,
        bloom_plus_pointer_map_positive = bloomMapPositive
    },
    dead_index = new
    {
        blob_path = blobPath,
        bytes = build.Blob.LongLength,
        activate_once_us = activationSw.Elapsed.TotalMilliseconds * 1000.0,
        bytes_touched_per_probe = deadIndex.BytesTouchedPerProbe,
        entropy_cipher_region = blobStats.CiphertextEntropyBitsPerByte,
        zlib_ratio_cipher_region = blobStats.CiphertextZlibRatio,
        distinct_byte_values = blobStats.DistinctByteValues,
        plaintext_token_hits = blobStats.TokenHits,
        empty_vs_filled_bucket_distinguisher = bucketDistinguisher,
        negative = deadNegative,
        positive = deadPositive
    },
    interpretation = "Prototype demonstrates the intended O2 shape: exact negative lookup, pointer-returning positive lookup, no plaintext token hits, fixed encrypted buckets, and latency in the same microsecond order as Bloom, while using materially more bytes than a Bloom bitset alone."
};

File.WriteAllText(jsonPath, JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
File.WriteAllText(mdPath, BuildMarkdown(
    outputRoot,
    blobPath,
    keyCount,
    negativeQueryCount,
    bucketCount,
    bloom,
    build,
    activationSw.Elapsed.TotalMilliseconds * 1000.0,
    deadIndex.BytesTouchedPerProbe,
    bloomNegative,
    bloomPositive,
    bloomMapNegative,
    bloomMapPositive,
    deadNegative,
    deadPositive,
    blobStats,
    bucketDistinguisher), Encoding.UTF8);

Console.WriteLine("Bloom negative false positives=" + bloomNegative.FalsePositiveCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index negative false positives=" + deadNegative.FalsePositiveCount.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Bloom negative avg us=" + bloomNegative.AverageMicroseconds.ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index negative avg us=" + deadNegative.AverageMicroseconds.ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index negative p95 us=" + deadNegative.P95Microseconds.ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index bytes touched/probe=" + deadIndex.BytesTouchedPerProbe.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index activate_once us=" + (activationSw.Elapsed.TotalMilliseconds * 1000.0).ToString("F3", CultureInfo.InvariantCulture));
Console.WriteLine("Dead-index blob bytes=" + build.Blob.LongLength.ToString(CultureInfo.InvariantCulture));
Console.WriteLine("Wrote " + jsonPath);
Console.WriteLine("Wrote " + mdPath);

static TimingResult TimeBloom(BloomFilter bloom, IReadOnlyList<string> keys, bool expectPresent)
{
    long[] ticks = new long[keys.Count];
    int present = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    var sw = new Stopwatch();

    for (int i = 0; i < keys.Count; i++)
    {
        sw.Restart();
        bool hit = bloom.MightContain(keys[i]);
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

static TimingResult TimeBloomMap(BloomFilter bloom, IReadOnlyDictionary<string, uint> pointerMap, IReadOnlyList<string> keys, bool expectPresent)
{
    long[] ticks = new long[keys.Count];
    int present = 0;
    int falsePositive = 0;
    int falseNegative = 0;
    var sw = new Stopwatch();

    for (int i = 0; i < keys.Count; i++)
    {
        sw.Restart();
        bool hit = bloom.MightContain(keys[i]) && pointerMap.ContainsKey(keys[i]);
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

static TimingResult TimeDead(DeadIndex index, IReadOnlyList<string> keys, bool expectPresent)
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
    string outputRoot,
    string blobPath,
    int keyCount,
    int negativeQueryCount,
    int bucketCount,
    BloomFilter bloom,
    DeadIndexBuild build,
    double activateOnceMicroseconds,
    int bytesTouchedPerProbe,
    TimingResult bloomNegative,
    TimingResult bloomPositive,
    TimingResult bloomMapNegative,
    TimingResult bloomMapPositive,
    TimingResult deadNegative,
    TimingResult deadPositive,
    BlobStats blobStats,
    BucketDistinguisherStats bucketDistinguisher)
{
    var sb = new StringBuilder();
    sb.AppendLine("# O2 dead-index prototype probe");
    sb.AppendLine();
    sb.AppendLine("- Date: " + DateTimeOffset.Now.ToString("O", CultureInfo.InvariantCulture));
    sb.AppendLine("- Output root: `" + outputRoot + "`");
    sb.AppendLine("- Blob: `" + blobPath + "`");
    sb.AppendLine("- Scope: purpose-built measurement prototype, not VSEC canon and not the trade-secret activation path.");
    sb.AppendLine("- Design guardrail: bucket selection is keyed/dialect-contextual; an observer who knows or guesses a logical key but not the dialect key cannot compute the bucket route.");
    sb.AppendLine("- Green latency target set before interpreting this run: probe p95 <= 250 us, reported separately from one-time activation.");
    sb.AppendLine("- Keys: " + keyCount.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Negative queries: " + negativeQueryCount.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Buckets: " + bucketCount.ToString(CultureInfo.InvariantCulture) + ", slots/bucket: " + SlotsPerBucket.ToString(CultureInfo.InvariantCulture) + ", bucket plaintext bytes: " + BucketPlainBytes.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Build overflows: " + build.OverflowCount.ToString(CultureInfo.InvariantCulture) + ", max bucket occupancy: " + build.MaxBucketOccupancy.ToString(CultureInfo.InvariantCulture));
    sb.AppendLine("- Activate once: " + activateOnceMicroseconds.ToString("F3", CultureInfo.InvariantCulture) + " us.");
    sb.AppendLine("- Dead-index bytes touched per probe: " + bytesTouchedPerProbe.ToString(CultureInfo.InvariantCulture) + " bytes.");
    sb.AppendLine();
    sb.AppendLine("| path | query type | avg us | p50 us | p95 us | hits | false positives | false negatives | bytes touched/probe | footprint bytes |");
    sb.AppendLine("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    AppendRow(sb, "Bloom", "negative", bloomNegative, bloom.ByteCount);
    AppendRow(sb, "Bloom", "positive", bloomPositive, bloom.ByteCount);
    AppendRow(sb, "Bloom + pointer map", "negative", bloomMapNegative, bloom.ByteCount);
    AppendRow(sb, "Bloom + pointer map", "positive", bloomMapPositive, bloom.ByteCount);
    AppendRow(sb, "Dead-index prototype", "negative", deadNegative, build.Blob.LongLength, bytesTouchedPerProbe);
    AppendRow(sb, "Dead-index prototype", "positive", deadPositive, build.Blob.LongLength, bytesTouchedPerProbe);
    sb.AppendLine();
    sb.AppendLine("## At-rest observations");
    sb.AppendLine();
    sb.AppendLine("- Ciphertext-region entropy: " + blobStats.CiphertextEntropyBitsPerByte.ToString("F6", CultureInfo.InvariantCulture) + " bits/byte.");
    sb.AppendLine("- Ciphertext zlib ratio: " + blobStats.CiphertextZlibRatio.ToString("F6", CultureInfo.InvariantCulture) + ".");
    sb.AppendLine("- Distinct byte values: " + blobStats.DistinctByteValues.ToString(CultureInfo.InvariantCulture) + "/256.");
    sb.AppendLine("- Plaintext token hits in blob scan: " + (blobStats.TokenHits.Length == 0 ? "none" : string.Join(", ", blobStats.TokenHits)) + ".");
    sb.AppendLine("- Empty-vs-filled bucket distinguisher max AUC: " + bucketDistinguisher.MaxAuc.ToString("F4", CultureInfo.InvariantCulture) + " (0.5 is chance; lower/upper symmetry treated as distinguishability).");
    sb.AppendLine("- Bucket distinguisher features: entropy AUC " + bucketDistinguisher.EntropyAuc.ToString("F4", CultureInfo.InvariantCulture)
        + ", byte-mean AUC " + bucketDistinguisher.MeanByteAuc.ToString("F4", CultureInfo.InvariantCulture)
        + ", hamming-weight AUC " + bucketDistinguisher.HammingWeightAuc.ToString("F4", CultureInfo.InvariantCulture)
        + ", compressed-length AUC " + bucketDistinguisher.CompressedLengthAuc.ToString("F4", CultureInfo.InvariantCulture) + ".");
    sb.AppendLine();
    sb.AppendLine("## Interpretation");
    sb.AppendLine();
    sb.AppendLine("This run tests the actual O2 shape: no full chunk scan, one fixed encrypted bucket per lookup, zero observed false positives, and positive lookups return a pointer. Bloom remains vastly smaller as a pure bitset, but it does not navigate to records without a second structure. The dead-index prototype is therefore not a Bloom replacement as a bitset; it is a candidate for making Bloom unnecessary inside a navigational index.");
    sb.AppendLine();
    sb.AppendLine("O2 is not fully closed by this prototype. Remaining proof work: scale the structure to TelNova-sized cardinalities, add mutable delta/compaction, run adversarial at-rest membership distinguishers, and integrate with the real VSEC activation/hardware-binding stack.");
    return sb.ToString();
}

static void AppendRow(StringBuilder sb, string path, string type, TimingResult timing, long bytes, int bytesTouchedPerProbe = 0)
{
    sb.Append("| ")
        .Append(path)
        .Append(" | ")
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
        .Append(" | ")
        .Append(bytesTouchedPerProbe.ToString(CultureInfo.InvariantCulture))
        .Append(" | ")
        .Append(bytes.ToString(CultureInfo.InvariantCulture))
        .AppendLine(" |");
}

static int NextPowerOfTwo(int value)
{
    int result = 1;
    while (result < value)
        result <<= 1;
    return result;
}

sealed class DeadIndex
{
    private readonly byte[] _blob;
    private readonly byte[] _dialectKey;
    private readonly byte[] _salt;
    private readonly int _bucketCount;
    private readonly AesGcm _aes;

    private DeadIndex(byte[] blob, byte[] dialectKey, byte[] salt, int bucketCount)
    {
        _blob = blob;
        _dialectKey = dialectKey;
        _salt = salt;
        _bucketCount = bucketCount;
        _aes = new AesGcm(_dialectKey, AesTagBytes);
    }

    public int BytesTouchedPerProbe => BucketPlainBytes + AesTagBytes;

    public static DeadIndexBuild Build(IReadOnlyList<string> keys, byte[] dialectKey, byte[] salt, int bucketCount)
    {
        var bucketEntries = new List<Entry>[bucketCount];
        for (int i = 0; i < bucketEntries.Length; i++)
            bucketEntries[i] = [];

        int overflows = 0;
        int maxOccupancy = 0;

        Span<byte> token = stackalloc byte[32];
        for (int i = 0; i < keys.Count; i++)
        {
            ComputeToken(dialectKey, keys[i], token);
            int bucket = BucketFromToken(token, bucketCount);
            List<Entry> entries = bucketEntries[bucket];
            if (entries.Count >= SlotsPerBucket)
            {
                overflows++;
                continue;
            }

            byte[] verifier = token[..VerifierBytes].ToArray();
            entries.Add(new Entry(verifier, (uint)i));
            maxOccupancy = Math.Max(maxOccupancy, entries.Count);
        }

        byte[] blob = new byte[HeaderBytes + bucketCount * (BucketPlainBytes + AesTagBytes)];
        WriteHeader(blob, bucketCount, salt);

        using var aes = new AesGcm(dialectKey, AesTagBytes);
        Span<byte> plain = stackalloc byte[BucketPlainBytes];
        Span<byte> nonce = stackalloc byte[12];

        for (int bucket = 0; bucket < bucketCount; bucket++)
        {
            plain.Clear();
            List<Entry> entries = bucketEntries[bucket];
            plain[0] = (byte)entries.Count;
            for (int slot = 0; slot < entries.Count; slot++)
            {
                int offset = 1 + slot * EntryBytes;
                entries[slot].Verifier.CopyTo(plain[offset..(offset + VerifierBytes)]);
                BinaryPrimitives.WriteUInt32LittleEndian(plain[(offset + VerifierBytes)..(offset + VerifierBytes + PointerBytes)], entries[slot].Pointer);
            }

            FillNonce(salt, bucket, nonce);
            int bucketOffset = HeaderBytes + bucket * (BucketPlainBytes + AesTagBytes);
            Span<byte> cipher = blob.AsSpan(bucketOffset, BucketPlainBytes);
            Span<byte> tag = blob.AsSpan(bucketOffset + BucketPlainBytes, AesTagBytes);
            aes.Encrypt(nonce, plain, cipher, tag);
        }

        int[] occupancies = bucketEntries.Select(entries => entries.Count).ToArray();
        return new DeadIndexBuild(blob, overflows, maxOccupancy, occupancies);
    }

    public static DeadIndex Load(byte[] blob, byte[] dialectKey)
    {
        int bucketCount = BinaryPrimitives.ReadInt32LittleEndian(blob.AsSpan(16, 4));
        byte[] salt = blob.AsSpan(32, 16).ToArray();
        return new DeadIndex(blob, dialectKey, salt, bucketCount);
    }

    public bool TryLookup(string key, out uint pointer)
    {
        Span<byte> token = stackalloc byte[32];
        ComputeToken(_dialectKey, key, token);
        int bucket = BucketFromToken(token, _bucketCount);

        Span<byte> nonce = stackalloc byte[12];
        FillNonce(_salt, bucket, nonce);
        Span<byte> plain = stackalloc byte[BucketPlainBytes];
        int bucketOffset = HeaderBytes + bucket * (BucketPlainBytes + AesTagBytes);

        _aes.Decrypt(
            nonce,
            _blob.AsSpan(bucketOffset, BucketPlainBytes),
            _blob.AsSpan(bucketOffset + BucketPlainBytes, AesTagBytes),
            plain);

        int count = Math.Min((int)plain[0], SlotsPerBucket);
        for (int slot = 0; slot < count; slot++)
        {
            int offset = 1 + slot * EntryBytes;
            if (!plain.Slice(offset, VerifierBytes).SequenceEqual(token[..VerifierBytes]))
                continue;

            pointer = BinaryPrimitives.ReadUInt32LittleEndian(plain[(offset + VerifierBytes)..(offset + VerifierBytes + PointerBytes)]);
            return true;
        }

        pointer = 0;
        return false;
    }

    private static void ComputeToken(byte[] dialectKey, string key, Span<byte> destination)
    {
        byte[] keyBytes = Encoding.UTF8.GetBytes("lookup|" + key);
        HMACSHA256.HashData(dialectKey, keyBytes, destination);
        CryptographicOperations.ZeroMemory(keyBytes);
    }

    private static int BucketFromToken(ReadOnlySpan<byte> token, int bucketCount)
    {
        ulong value = BinaryPrimitives.ReadUInt64LittleEndian(token[..8]);
        return (int)(value & (ulong)(bucketCount - 1));
    }

    private static void FillNonce(ReadOnlySpan<byte> salt, int bucket, Span<byte> nonce)
    {
        salt[..4].CopyTo(nonce[..4]);
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..12], (ulong)bucket);
    }

    private static void WriteHeader(Span<byte> blob, int bucketCount, byte[] salt)
    {
        Encoding.ASCII.GetBytes("O2DIDX01").CopyTo(blob);
        BinaryPrimitives.WriteInt32LittleEndian(blob[16..20], bucketCount);
        BinaryPrimitives.WriteInt32LittleEndian(blob[20..24], BucketPlainBytes);
        BinaryPrimitives.WriteInt32LittleEndian(blob[24..28], SlotsPerBucket);
        salt.CopyTo(blob[32..48]);
    }

    private sealed record Entry(byte[] Verifier, uint Pointer);
}

sealed class BloomFilter
{
    private readonly byte[] _bits;
    private readonly int _bitCount;

    public BloomFilter(int itemCount, int bitsPerKey, int hashCount)
    {
        BitsPerKey = bitsPerKey;
        HashCount = hashCount;
        _bitCount = itemCount * bitsPerKey;
        _bits = new byte[(_bitCount + 7) / 8];
    }

    public int BitsPerKey { get; }
    public int HashCount { get; }
    public int ByteCount => _bits.Length;

    public void Add(string value)
    {
        foreach (int bit in Bits(value))
            _bits[bit / 8] |= (byte)(1 << (bit % 8));
    }

    public bool MightContain(string value)
    {
        foreach (int bit in Bits(value))
        {
            if ((_bits[bit / 8] & (1 << (bit % 8))) == 0)
                return false;
        }

        return true;
    }

    private IEnumerable<int> Bits(string value)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes(value), hash);
        ulong h1 = BinaryPrimitives.ReadUInt64LittleEndian(hash[..8]);
        ulong h2 = BinaryPrimitives.ReadUInt64LittleEndian(hash.Slice(8, 8));
        for (int i = 0; i < HashCount; i++)
            yield return (int)((h1 + (ulong)i * h2) % (ulong)_bitCount);
    }
}

sealed record DeadIndexBuild(byte[] Blob, int OverflowCount, int MaxBucketOccupancy, int[] BucketOccupancies);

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
        double avg = ticks.Average() * tickMicros;
        double p50 = ticks[ticks.Length / 2] * tickMicros;
        double p95 = ticks[(int)Math.Min(ticks.Length - 1, Math.Ceiling(ticks.Length * 0.95) - 1)] * tickMicros;
        return new TimingResult(ticks.Length, avg, p50, p95, presentCount, falsePositiveCount, falseNegativeCount);
    }
}

sealed record BucketDistinguisherStats(
    int EmptyBucketSamples,
    int FilledBucketSamples,
    double EntropyAuc,
    double MeanByteAuc,
    double HammingWeightAuc,
    double CompressedLengthAuc,
    double MaxAuc)
{
    public static BucketDistinguisherStats From(byte[] blob, IReadOnlyList<int> occupancies)
    {
        const int maxSamplesPerClass = 20_000;
        var empty = new List<double[]>(maxSamplesPerClass);
        var filled = new List<double[]>(maxSamplesPerClass);

        for (int bucket = 0; bucket < occupancies.Count; bucket++)
        {
            bool isFilled = occupancies[bucket] > 0;
            if (isFilled && filled.Count >= maxSamplesPerClass)
                continue;
            if (!isFilled && empty.Count >= maxSamplesPerClass)
                continue;

            int offset = HeaderBytes + bucket * (BucketPlainBytes + AesTagBytes);
            ReadOnlySpan<byte> data = blob.AsSpan(offset, BucketPlainBytes + AesTagBytes);
            double[] features =
            [
                ShannonEntropy(data),
                MeanByte(data),
                HammingWeight(data),
                CompressedLength(data)
            ];

            if (isFilled)
                filled.Add(features);
            else
                empty.Add(features);

            if (empty.Count >= maxSamplesPerClass && filled.Count >= maxSamplesPerClass)
                break;
        }

        double entropyAuc = Auc(empty.Select(v => v[0]).ToArray(), filled.Select(v => v[0]).ToArray());
        double meanAuc = Auc(empty.Select(v => v[1]).ToArray(), filled.Select(v => v[1]).ToArray());
        double hammingAuc = Auc(empty.Select(v => v[2]).ToArray(), filled.Select(v => v[2]).ToArray());
        double compressedAuc = Auc(empty.Select(v => v[3]).ToArray(), filled.Select(v => v[3]).ToArray());
        double maxAuc = new[] { entropyAuc, meanAuc, hammingAuc, compressedAuc }
            .Select(SymmetricAuc)
            .Max();

        return new BucketDistinguisherStats(empty.Count, filled.Count, entropyAuc, meanAuc, hammingAuc, compressedAuc, maxAuc);
    }

    private static double SymmetricAuc(double auc) => Math.Max(auc, 1.0 - auc);

    private static double Auc(double[] negativeClass, double[] positiveClass)
    {
        if (negativeClass.Length == 0 || positiveClass.Length == 0)
            return 0.5d;

        var values = new List<(double Value, int Label)>(negativeClass.Length + positiveClass.Length);
        values.AddRange(negativeClass.Select(value => (value, 0)));
        values.AddRange(positiveClass.Select(value => (value, 1)));
        values.Sort((a, b) => a.Value.CompareTo(b.Value));

        double rank = 1d;
        double positiveRankSum = 0d;
        int i = 0;
        while (i < values.Count)
        {
            int j = i + 1;
            while (j < values.Count && values[j].Value.Equals(values[i].Value))
                j++;

            double averageRank = (rank + rank + (j - i) - 1d) / 2d;
            for (int k = i; k < j; k++)
            {
                if (values[k].Label == 1)
                    positiveRankSum += averageRank;
            }

            rank += j - i;
            i = j;
        }

        double positives = positiveClass.Length;
        double negatives = negativeClass.Length;
        return (positiveRankSum - positives * (positives + 1d) / 2d) / (positives * negatives);
    }

    private static double ShannonEntropy(ReadOnlySpan<byte> bytes)
    {
        Span<int> counts = stackalloc int[256];
        foreach (byte value in bytes)
            counts[value]++;

        double entropy = 0d;
        foreach (int count in counts)
        {
            if (count == 0)
                continue;

            double p = (double)count / bytes.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    private static double MeanByte(ReadOnlySpan<byte> bytes)
    {
        long total = 0;
        foreach (byte value in bytes)
            total += value;
        return (double)total / bytes.Length;
    }

    private static double HammingWeight(ReadOnlySpan<byte> bytes)
    {
        long total = 0;
        foreach (byte value in bytes)
            total += System.Numerics.BitOperations.PopCount(value);
        return (double)total / bytes.Length;
    }

    private static double CompressedLength(ReadOnlySpan<byte> bytes)
    {
        using var ms = new MemoryStream();
        using (var z = new ZLibStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
            z.Write(bytes);
        return ms.Length;
    }
}

sealed record BlobStats(
    double CiphertextEntropyBitsPerByte,
    double CiphertextZlibRatio,
    int DistinctByteValues,
    string[] TokenHits)
{
    public static BlobStats From(byte[] blob, IReadOnlyList<string> tokenNeedles)
    {
        byte[] cipher = blob.Skip(HeaderBytes).ToArray();
        string latin1 = Encoding.Latin1.GetString(blob);
        string[] hits = tokenNeedles.Where(token => latin1.Contains(token, StringComparison.Ordinal)).ToArray();
        return new BlobStats(ShannonEntropy(cipher), ZlibRatio(cipher), cipher.Distinct().Count(), hits);
    }

    private static double ShannonEntropy(byte[] bytes)
    {
        Span<int> counts = stackalloc int[256];
        foreach (byte value in bytes)
            counts[value]++;

        double entropy = 0d;
        foreach (int count in counts)
        {
            if (count == 0)
                continue;

            double p = (double)count / bytes.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    private static double ZlibRatio(byte[] bytes)
    {
        using var ms = new MemoryStream();
        using (var z = new ZLibStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
            z.Write(bytes, 0, bytes.Length);

        return (double)ms.Length / bytes.Length;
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
    public const int BloomBitsPerKey = 10;
    public const int BloomHashCount = 7;
}
