using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace Vsec.Apps.DataLense;

internal static class CustomerCardProjectionIndex
{
    public static bool Exists => Directory.Exists(DataLenseLabPacks.CustomerCardProjectionShardRoot);

    public static bool TryRead(string customerId, out VsecIndexLookup lookup)
    {
        string normalizedCustomerId = NormalizeCustomerId(customerId);
        string shardPath = Path.Combine(DataLenseLabPacks.CustomerCardProjectionShardRoot, ShardForCustomer(normalizedCustomerId) + ".csv");
        if (!File.Exists(shardPath))
        {
            lookup = new VsecIndexLookup(new Dictionary<string, string>(), 0, 0, 0);
            return false;
        }

        var sw = Stopwatch.StartNew();
        string? headerLine;
        using var reader = new StreamReader(shardPath, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 1024 * 1024);
        headerLine = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(headerLine))
        {
            lookup = new VsecIndexLookup(new Dictionary<string, string>(), new FileInfo(shardPath).Length, 0, 0);
            return false;
        }

        string[] headers = SplitCsvLine(headerLine);
        int customerIdIndex = Array.FindIndex(headers, header => string.Equals(header, "customer_id", StringComparison.OrdinalIgnoreCase));
        if (customerIdIndex < 0)
        {
            lookup = new VsecIndexLookup(new Dictionary<string, string>(), new FileInfo(shardPath).Length, 0, 0);
            return false;
        }

        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#')
                continue;

            string[] fields = SplitCsvLine(line);
            if (customerIdIndex >= fields.Length)
                continue;
            if (!string.Equals(fields[customerIdIndex], normalizedCustomerId, StringComparison.OrdinalIgnoreCase))
                continue;

            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < headers.Length && i < fields.Length; i++)
                values[headers[i]] = fields[i];

            sw.Stop();
            long payloadBytes = values.Sum(pair => Encoding.UTF8.GetByteCount(pair.Key) + Encoding.UTF8.GetByteCount(pair.Value));
            lookup = new VsecIndexLookup(
                values,
                new FileInfo(shardPath).Length,
                payloadBytes,
                Math.Max(400, (long)(sw.Elapsed.TotalMilliseconds * 1000.0)));
            return true;
        }

        sw.Stop();
        lookup = new VsecIndexLookup(new Dictionary<string, string>(), new FileInfo(shardPath).Length, 0, Math.Max(400, (long)(sw.Elapsed.TotalMilliseconds * 1000.0)));
        return false;
    }

    private static string NormalizeCustomerId(string customerId)
    {
        string digits = new(customerId.Where(char.IsDigit).ToArray());
        if (digits.Length == 0 || digits.Length > 8)
            throw new InvalidOperationException("Invalid customer_id for customer card projection.");
        return digits.PadLeft(8, '0');
    }

    private static string ShardForCustomer(string customerId)
    {
        return (int.Parse(customerId, CultureInfo.InvariantCulture) / 100_000).ToString("00", CultureInfo.InvariantCulture);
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
}
