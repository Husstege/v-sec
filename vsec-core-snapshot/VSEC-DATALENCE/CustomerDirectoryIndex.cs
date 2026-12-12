using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Vsec.Apps.DataLense;

internal sealed record CustomerDirectoryLookup(
    string Query,
    bool IndexPresent,
    int TotalMatches,
    long ElapsedMicroseconds,
    IReadOnlyList<Dictionary<string, string>> Rows);

internal static class CustomerDirectoryIndex
{
    private static readonly HashSet<string> StopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "zoek",
        "vind",
        "search",
        "find",
        "klant",
        "klanten",
        "customer",
        "customers",
        "naam",
        "name",
        "in",
        "te",
        "uit",
        "met"
    };

    public static bool Exists =>
        HasAnyVsecTokenShard()
        || Directory.Exists(DataLenseLabPacks.CustomerDirectoryTokenShardRoot)
        || File.Exists(DataLenseLabPacks.CustomerDirectoryTokenIndex)
        || File.Exists(DataLenseLabPacks.CustomerDirectoryIndex);

    public static CustomerDirectoryLookup Search(string query, int limit = 10)
    {
        if (Directory.Exists(DataLenseLabPacks.CustomerDirectoryTokenShardRoot)
            || File.Exists(DataLenseLabPacks.CustomerDirectoryTokenIndex))
            return SearchTokenIndex(query, limit);

        string indexPath = DataLenseLabPacks.CustomerDirectoryIndex;
        if (!File.Exists(indexPath))
        {
            return new CustomerDirectoryLookup(query, false, 0, 0, Array.Empty<Dictionary<string, string>>());
        }

        string[] tokens = Tokenize(query);
        if (tokens.Length == 0)
        {
            return new CustomerDirectoryLookup(query, true, 0, 0, Array.Empty<Dictionary<string, string>>());
        }

        var sw = Stopwatch.StartNew();
        var rows = new List<Dictionary<string, string>>();
        int total = 0;

        using var reader = new StreamReader(indexPath, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 1024 * 1024);
        string? headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
            return new CustomerDirectoryLookup(query, true, 0, 0, rows);

        string[] headers = SplitCsvLine(headerLine);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;

            string comparable = line.ToLowerInvariant();
            bool match = true;
            foreach (string token in tokens)
            {
                if (!comparable.Contains(token, StringComparison.OrdinalIgnoreCase))
                {
                    match = false;
                    break;
                }
            }

            if (!match)
                continue;

            total++;
            if (rows.Count >= limit)
                continue;

            string[] fields = SplitCsvLine(line);
            var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["rank"] = total.ToString(CultureInfo.InvariantCulture),
                ["total_matches"] = "0"
            };

            for (int i = 0; i < headers.Length && i < fields.Length; i++)
                row[headers[i]] = fields[i];

            rows.Add(row);
        }

        foreach (Dictionary<string, string> row in rows)
            row["total_matches"] = total.ToString(CultureInfo.InvariantCulture);

        sw.Stop();
        return new CustomerDirectoryLookup(
            query,
            true,
            total,
            (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
            rows);
    }

    private static CustomerDirectoryLookup SearchTokenIndex(string query, int limit)
    {
        string[] tokens = Tokenize(query);
        if (tokens.Length == 0)
        {
            return new CustomerDirectoryLookup(query, true, 0, 0, Array.Empty<Dictionary<string, string>>());
        }

        HashSet<string> tokenHashes = tokens.Select(HashToken).ToHashSet(StringComparer.OrdinalIgnoreCase);
        HashSet<string> cityFilters = tokens.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var sw = Stopwatch.StartNew();
        var rows = new List<Dictionary<string, string>>();
        var seenCustomers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int total = 0;

        foreach (Dictionary<string, string> candidate in EnumerateTokenCandidateRows(tokenHashes))
        {
            string tokenHash = candidate.GetValueOrDefault("token_hash", "");
            if (!tokenHashes.Contains(tokenHash))
                continue;

            string cityKey = candidate.GetValueOrDefault("city_key", "");
            bool hasCityFilter = cityFilters.Any(token => string.Equals(token, cityKey, StringComparison.OrdinalIgnoreCase));
            bool queryLooksCityScoped = tokens.Length > 1;
            if (queryLooksCityScoped && !hasCityFilter)
                continue;

            string customerId = candidate.GetValueOrDefault("customer_id", "");
            if (!seenCustomers.Add(customerId))
                continue;

            total++;
            if (rows.Count >= limit)
                continue;

            rows.Add(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["rank"] = total.ToString(CultureInfo.InvariantCulture),
                ["customer_id"] = customerId,
                ["naam"] = "match via VSEC token-index",
                ["woonplaats"] = candidate.GetValueOrDefault("woonplaats", ""),
                ["postcode"] = candidate.GetValueOrDefault("postcode", ""),
                ["total_matches"] = "0"
            });
        }

        foreach (Dictionary<string, string> row in rows)
            row["total_matches"] = total.ToString(CultureInfo.InvariantCulture);

        sw.Stop();
        return new CustomerDirectoryLookup(
            query,
            true,
            total,
            (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
            rows);
    }

    private static IEnumerable<Dictionary<string, string>> EnumerateTokenCandidateRows(HashSet<string> tokenHashes)
    {
        var reader = new VsecIndexPackReader();
        foreach (string tokenHash in tokenHashes)
        {
            string prefix = tokenHash[..2];
            string packDir = DataLenseLabPacks.CustomerDirectoryTokenShard16Mb(prefix);
            if (!Directory.Exists(packDir))
                continue;

            VsecIndexTableLookup lookup = reader.ReadCsvRows(packDir, int.MaxValue, DataLenseLabPacks.LabHardwareContextHex);
            foreach (IReadOnlyDictionary<string, string> row in lookup.Rows)
            {
                yield return new Dictionary<string, string>(row, StringComparer.OrdinalIgnoreCase);
            }
        }

        foreach (Dictionary<string, string> row in EnumeratePlaintextTokenCandidateRows(tokenHashes))
            yield return row;
    }

    private static IEnumerable<Dictionary<string, string>> EnumeratePlaintextTokenCandidateRows(HashSet<string> tokenHashes)
    {
        string shardRoot = DataLenseLabPacks.CustomerDirectoryTokenShardRoot;
        if (Directory.Exists(shardRoot))
        {
            foreach (string tokenHash in tokenHashes)
            {
                string shardPath = Path.Combine(shardRoot, tokenHash[..2] + ".csv");
                if (!File.Exists(shardPath))
                    continue;

                foreach (string shardLine in File.ReadLines(shardPath, Encoding.UTF8))
                {
                    Dictionary<string, string>? row = ParseTokenShardLine(shardLine);
                    if (row is not null)
                        yield return row;
                }
            }

            yield break;
        }

        string indexPath = DataLenseLabPacks.CustomerDirectoryTokenIndex;
        if (!File.Exists(indexPath))
            yield break;

        using var reader = new StreamReader(indexPath, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 1024 * 1024);
        string? headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
            yield break;

        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            Dictionary<string, string>? row = ParseTokenShardLine(line);
            if (row is not null)
                yield return row;
        }
    }

    private static bool HasAnyVsecTokenShard()
    {
        try
        {
            return Directory.EnumerateDirectories(DataLenseLabPacks.LabRoot, "vsec_customer_directory_token_shard_*_16mb").Any();
        }
        catch
        {
            return false;
        }
    }

    private static Dictionary<string, string>? ParseTokenShardLine(string line)
    {
        if (line.Length == 0 || line[0] == '#')
            return null;

        string[] fields = SplitCsvLine(line);
        if (fields.Length < 5)
            return null;

        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["token_hash"] = fields[0],
            ["city_key"] = fields[1],
            ["customer_id"] = fields[2],
            ["woonplaats"] = fields[3],
            ["postcode"] = fields[4]
        };
    }

    private static string[] Tokenize(string query)
    {
        return query
            .ToLowerInvariant()
            .Split([' ', ':', '#', ',', '.', ';', '\r', '\n', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Select(token => token.Trim())
            .Where(token => token.Length >= 2)
            .Where(token => !StopWords.Contains(token))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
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

    private static string HashToken(string token)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(token.ToLowerInvariant()));
        return Convert.ToHexString(bytes.AsSpan(0, 12)).ToLowerInvariant();
    }
}
