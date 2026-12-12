using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vsec.Apps.DataLense;

const int RecordBytes = 128;
const int MaxRecords = 32;
const int MarkerOffset = 16;
const int MarkerBytes = 16;
var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
try
{
    using var document = JsonDocument.Parse(Console.In.ReadLine() ?? "");
    if (document.RootElement.TryGetProperty("fixture_catalog", out _))
        return IndexRouting.Run(document.RootElement, options);
    var request = document.RootElement.Deserialize<FixtureRequest>(options)
        ?? throw new InvalidDataException();
    byte[] key = Convert.FromBase64String(request.ScopeKey);
    byte[] fixture = Convert.FromBase64String(request.FixtureChunk);
    byte[]? extracted = null;
    try
    {
        if (key.Length != 32 || fixture.Length == 0 || fixture.Length > MaxRecords * RecordBytes
            || fixture.Length % RecordBytes != 0 || request.Slot < 0
            || request.Slot >= fixture.Length / RecordBytes)
        {
            throw new InvalidDataException();
        }
        for (int start = 0; start < fixture.Length; start += RecordBytes)
        {
            if (!fixture.AsSpan(start + MarkerOffset, MarkerBytes).StartsWith("MK"u8))
                throw new InvalidDataException();
        }
        byte[] container = VsecChunkCrypto.EncryptSinglePayload(fixture, key);
        string containerHash = Convert.ToHexString(SHA256.HashData(container));
        string fixtureHash = Convert.ToHexString(SHA256.HashData(fixture));
        CryptographicOperations.ZeroMemory(fixture);

        extracted = VsecChunkCrypto.DecryptSinglePayload(container, containerHash, fixtureHash, key);
        string response = Convert.ToBase64String(extracted.AsSpan(request.Slot * RecordBytes, RecordBytes));
        CryptographicOperations.ZeroMemory(extracted);
        NativeChunkCounters.ObserveReleased(extracted);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            response,
            source_bytes_read = container.Length,
            ciphertext_bytes_submitted = NativeChunkCounters.Submitted,
            plaintext_bytes_written = NativeChunkCounters.Authenticated,
            authenticated_plaintext_bytes = NativeChunkCounters.Authenticated,
            peak_tracked_plaintext_bytes = NativeChunkCounters.PeakBytes,
            peak_readable_markers = NativeChunkCounters.PeakMarkers,
            residual_markers = NativeChunkCounters.ResidualMarkers,
        }));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(fixture);
        if (extracted is not null)
            CryptographicOperations.ZeroMemory(extracted);
    }
}
catch (Exception error) when (error is JsonException or FormatException or InvalidDataException
    or InvalidOperationException or CryptographicException or ArgumentException)
{
    Console.Error.WriteLine("The native VSEC component rejected the synthetic fixture.");
    return 2;
}
return 0;

internal sealed record FixtureRequest(string ScopeKey, string FixtureChunk, int Slot);

internal static class NativeChunkCounters
{
    public static int Submitted { get; set; }
    public static int Authenticated { get; private set; }
    public static int PeakBytes { get; private set; }
    public static int PeakMarkers { get; private set; }
    public static int ResidualMarkers { get; private set; }

    public static void Reset()
    {
        Submitted = 0;
        Authenticated = 0;
        PeakBytes = 0;
        PeakMarkers = 0;
        ResidualMarkers = 0;
    }

    public static void ObserveAuthenticated(byte[] buffer)
    {
        Authenticated += buffer.Length;
        Observe(buffer);
    }

    public static void Observe(params byte[][] buffers)
    {
        var markers = new HashSet<string>();
        int bytes = 0;
        foreach (byte[] buffer in buffers)
        {
            bytes += buffer.Length;
            Scan(buffer, markers);
        }
        PeakBytes = Math.Max(PeakBytes, bytes);
        PeakMarkers = Math.Max(PeakMarkers, markers.Count);
    }

    public static void ObserveReleased(byte[] buffer)
    {
        var markers = new HashSet<string>();
        Scan(buffer, markers);
        ResidualMarkers += markers.Count;
    }

    public static void ObserveDecodedIndex(byte[] payload, string text)
    {
        PeakBytes = Math.Max(PeakBytes, payload.Length + text.Length * sizeof(char));
    }

    private static void Scan(ReadOnlySpan<byte> buffer, HashSet<string> markers)
    {
        while (buffer.Length >= 16)
        {
            int offset = buffer.IndexOf("MK"u8);
            if (offset < 0 || buffer.Length - offset < 16)
                return;
            ReadOnlySpan<byte> marker = buffer.Slice(offset, 16);
            bool valid = true;
            foreach (byte digit in marker[2..])
            {
                if (digit is not (>= (byte)'0' and <= (byte)'9') and not (>= (byte)'a' and <= (byte)'f'))
                {
                    valid = false;
                    break;
                }
            }
            if (valid)
                markers.Add(Encoding.ASCII.GetString(marker));
            buffer = buffer[(offset + 2)..];
        }
    }
}
