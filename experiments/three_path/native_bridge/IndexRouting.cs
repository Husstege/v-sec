using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Vsec.Apps.DataLense;

internal static class IndexRouting
{
    private const int RegionBytes = 4;
    private const int RecordKeyBytes = 16;
    private const int MaxCatalogBytes = 512 * 1024;
    private static readonly byte[] Header = "region,record_id,chunk,slot\n"u8.ToArray();

    public static int Run(JsonElement input, JsonSerializerOptions options)
    {
        var fixture = input.Deserialize<RoutingFixture>(options) ?? throw new InvalidDataException();
        byte[] key = Convert.FromBase64String(fixture.ScopeKey);
        byte[] catalog = Convert.FromBase64String(fixture.FixtureCatalog);
        byte[] container;
        string catalogHash;
        try
        {
            if (key.Length != 32 || catalog.Length > MaxCatalogBytes || !catalog.AsSpan().StartsWith(Header))
                throw new InvalidDataException();
            container = VsecChunkCrypto.EncryptSinglePayload(catalog, key);
            catalogHash = Convert.ToHexString(SHA256.HashData(catalog));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(catalog);
        }
        string containerHash = Convert.ToHexString(SHA256.HashData(container));
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            protected_catalog_bytes = container.Length,
            cleartext_catalog_header_visible = container.AsSpan().IndexOf(Header) >= 0,
        }));
        while (Console.In.ReadLine() is { } line)
        {
            var request = JsonSerializer.Deserialize<RoutingQuery>(line, options) ?? throw new InvalidDataException();
            Query(request, container, containerHash, catalogHash);
        }
        return 0;
    }

    private static void Query(RoutingQuery request, byte[] container, string containerHash, string catalogHash)
    {
        if (request.RouteKey.Length != RecordKeyBytes || !request.RouteKey.StartsWith('R')
            || request.RouteKey.AsSpan(1).ContainsAnyExceptInRange('0', '9'))
            throw new InvalidDataException();
        byte[] key = Convert.FromBase64String(request.ScopeKey);
        byte[]? extracted = null;
        try
        {
            if (key.Length != 32)
                throw new InvalidDataException();
            NativeChunkCounters.Reset();
            extracted = VsecChunkCrypto.DecryptSinglePayload(container, containerHash, catalogHash, key);
            string csv = Encoding.ASCII.GetString(extracted);
            NativeChunkCounters.ObserveDecodedIndex(extracted, csv);
            var row = VsecIndexPackReader.ExperimentLookupFixtureRow(csv, new Dictionary<string, string>
            {
                ["region"] = request.RouteKey[..RegionBytes],
                ["record_id"] = request.RouteKey[RegionBytes..],
            });
            CryptographicOperations.ZeroMemory(extracted);
            NativeChunkCounters.ObserveReleased(extracted);
            int[]? location = row is null ? null : [
                int.Parse(row["chunk"], System.Globalization.CultureInfo.InvariantCulture),
                int.Parse(row["slot"], System.Globalization.CultureInfo.InvariantCulture),
            ];
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                location,
                index_bytes_read = container.Length,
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
            if (extracted is not null)
                CryptographicOperations.ZeroMemory(extracted);
        }
    }

    private sealed record RoutingFixture(string ScopeKey, string FixtureCatalog);
    private sealed record RoutingQuery(string ScopeKey, string RouteKey);
}
