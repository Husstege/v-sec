using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Parquet;
using Parquet.Data;
using Parquet.Schema;

namespace Vsec.Apps.DataLense;

internal static class InvoiceIndexed8Reader
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static bool Exists =>
        Directory.Exists(DataLenseLabPacks.InvoiceIndexed8SourceRoot)
        && Directory.Exists(DataLenseLabPacks.InvoiceIndexed8CustomerLocatorCatalog16Mb);

    public static bool TryReadSummary(
        string customerId,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        int take,
        out VsecIndexTableLookup lookup)
    {
        lookup = new VsecIndexTableLookup([], 0, 0, 0);
        if (!TryFindCustomerSource(customerId, reader, hardwareContextHex, out CustomerSource source))
            return false;

        VsecIndexTableLookup lineLookup = ReadCustomerLinesFromChunk(source, reader, hardwareContextHex, invoiceRef: null);
        IReadOnlyList<IReadOnlyDictionary<string, string>> rows = BuildSummaryRows(lineLookup.Rows)
            .OrderByDescending(row => row.GetValueOrDefault("factuur_datum", ""))
            .ThenByDescending(row => ParseLong(row.GetValueOrDefault("factuur_id", "0")))
            .Take(take)
            .ToList();

        lookup = new VsecIndexTableLookup(
            rows,
            source.BlobBytes + lineLookup.BlobBytes,
            source.PayloadBytes + lineLookup.PayloadDataBytes,
            source.ElapsedMicroseconds + lineLookup.ElapsedMicroseconds);
        return true;
    }

    public static bool TryReadDetail(
        string customerId,
        string invoiceRef,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        int take,
        out VsecIndexTableLookup lookup)
    {
        lookup = new VsecIndexTableLookup([], 0, 0, 0);
        if (!TryFindCustomerSource(customerId, reader, hardwareContextHex, out CustomerSource source))
            return false;

        string normalizedInvoice = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
        VsecIndexTableLookup lineLookup = ReadCustomerLinesFromChunk(source, reader, hardwareContextHex, normalizedInvoice);
        if (lineLookup.Rows.Count == 0)
        {
            lookup = new VsecIndexTableLookup(
                [],
                source.BlobBytes + lineLookup.BlobBytes,
                source.PayloadBytes + lineLookup.PayloadDataBytes,
                source.ElapsedMicroseconds + lineLookup.ElapsedMicroseconds);
            return true;
        }

        IReadOnlyList<IReadOnlyDictionary<string, string>> rows = BuildDetailRows(lineLookup.Rows)
            .Take(take)
            .ToList();
        lookup = new VsecIndexTableLookup(
            rows,
            source.BlobBytes + lineLookup.BlobBytes,
            source.PayloadBytes + lineLookup.PayloadDataBytes,
            source.ElapsedMicroseconds + lineLookup.ElapsedMicroseconds);
        return true;
    }

    public static bool TryMaterializeDetail(
        string role,
        string customerId,
        string invoiceRef,
        string exactPackDir,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        out VsecInvoiceDetailMaterializeResult result)
    {
        var sw = Stopwatch.StartNew();
        string normalizedCustomer = NormalizeCustomerId(customerId);
        string normalizedInvoice = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
        if (!TryReadDetail(
            normalizedCustomer,
            normalizedInvoice,
            reader,
            hardwareContextHex,
            80,
            out VsecIndexTableLookup detailLookup))
        {
            sw.Stop();
            result = new VsecInvoiceDetailMaterializeResult(
                false,
                "invoice_indexed8_missing",
                exactPackDir,
                DataLenseLabPacks.InvoiceIndexed8SourceRoot,
                0,
                0,
                0,
                (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
                "Indexed8 invoice source is not present on this carrier.");
            return false;
        }

        if (detailLookup.Rows.Count == 0)
        {
            sw.Stop();
            result = new VsecInvoiceDetailMaterializeResult(
                false,
                "invoice_indexed8_missing_invoice",
                exactPackDir,
                DataLenseLabPacks.InvoiceIndexed8SourceRoot,
                0,
                detailLookup.BlobBytes,
                detailLookup.PayloadDataBytes,
                detailLookup.ElapsedMicroseconds + (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
                "Indexed8 source was opened, but the requested invoice was not found in the customer chunk.");
            return false;
        }

        string csvText = BuildCsv(detailLookup.Rows);
        VsecIndexPackWriter.WriteSingleChunkCsvPack(
            exactPackDir,
            "invoice_detail_" + normalizedCustomer + "_" + MicroLlemIndexBuilder.InvoiceDetailKey(normalizedCustomer, normalizedInvoice) + ".csv",
            csvText,
            hardwareContextHex);

        sw.Stop();
        MicroLlemAuditLog.AppendInvoiceDetailMaterialized(
            role,
            normalizedCustomer,
            normalizedInvoice,
            DataLenseLabPacks.InvoiceIndexed8SourceRoot,
            exactPackDir,
            detailLookup.Rows.Count);

        result = new VsecInvoiceDetailMaterializeResult(
            true,
            "invoice_detail_materialized_from_indexed8_vsec_chunk",
            exactPackDir,
            DataLenseLabPacks.InvoiceIndexed8SourceRoot,
            detailLookup.Rows.Count,
            detailLookup.BlobBytes,
            detailLookup.PayloadDataBytes,
            detailLookup.ElapsedMicroseconds + (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
            "Materialized exact invoice-detail projection from Indexed8 VSEC catalog, locator shard and one 8MB invoice chunk.");
        return true;
    }

    private static bool TryFindCustomerSource(
        string customerId,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        out CustomerSource source)
    {
        source = default;
        string normalizedCustomer = NormalizeCustomerId(customerId);
        if (!Directory.Exists(DataLenseLabPacks.InvoiceIndexed8CustomerLocatorCatalog16Mb))
            return false;

        VsecPayloadLookup? catalogPayload = null;
        try
        {
            catalogPayload = reader.ReadSingleChunkPayload(
                DataLenseLabPacks.InvoiceIndexed8CustomerLocatorCatalog16Mb,
                hardwareContextHex);
            CustomerLocatorCatalog? catalog = JsonSerializer.Deserialize<CustomerLocatorCatalog>(catalogPayload.Payload, JsonOptions);
            CustomerLocatorShard? shard = catalog?.Shards.FirstOrDefault(item =>
                string.CompareOrdinal(item.FirstCustomerId, normalizedCustomer) <= 0
                && string.CompareOrdinal(normalizedCustomer, item.LastCustomerId) <= 0);
            if (shard is null)
                return false;

            string shardPackDir = DataLenseLabPacks.InvoiceIndexed8CustomerLocatorShard(shard.RelativePackDir);
            if (!Directory.Exists(shardPackDir))
                return false;

            VsecIndexTableLookup shardLookup = reader.ReadCsvRows(shardPackDir, int.MaxValue, hardwareContextHex);
            IReadOnlyDictionary<string, string>? row = shardLookup.Rows.FirstOrDefault(item =>
                string.Equals(item.GetValueOrDefault("customer_id", ""), normalizedCustomer, StringComparison.OrdinalIgnoreCase));
            if (row is null)
                return false;

            int chunkFirst = ParseInt(row.GetValueOrDefault("chunk_first", "-1"));
            int chunkLast = ParseInt(row.GetValueOrDefault("chunk_last", "-1"));
            if (chunkFirst < 0 || chunkLast < chunkFirst)
                return false;

            source = new CustomerSource(
                normalizedCustomer,
                chunkFirst,
                chunkLast,
                catalogPayload.BlobBytes + shardLookup.BlobBytes,
                catalogPayload.PayloadDataBytes + shardLookup.PayloadDataBytes,
                catalogPayload.ElapsedMicroseconds + shardLookup.ElapsedMicroseconds);
            return true;
        }
        finally
        {
            if (catalogPayload?.Payload is not null)
                CryptographicOperations.ZeroMemory(catalogPayload.Payload);
        }
    }

    private static VsecIndexTableLookup ReadCustomerLinesFromChunk(
        CustomerSource source,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        string? invoiceRef)
    {
        var sw = Stopwatch.StartNew();
        var rows = new List<IReadOnlyDictionary<string, string>>();
        long blobBytes = 0;
        long payloadBytes = 0;
        long decryptMicros = 0;

        for (int chunkId = source.ChunkFirst; chunkId <= source.ChunkLast; chunkId++)
        {
            string chunkName = "chunk_" + chunkId.ToString("D6", CultureInfo.InvariantCulture);
            string chunkPackDir = DataLenseLabPacks.InvoiceIndexed8Chunk(chunkName);
            if (!Directory.Exists(chunkPackDir))
                throw new InvalidOperationException("Indexed8 invoice chunk pack not found: " + chunkPackDir);

            VsecPayloadLookup payload = reader.ReadSingleChunkPayload(chunkPackDir, hardwareContextHex);
            blobBytes += payload.BlobBytes;
            payloadBytes += payload.PayloadDataBytes;
            decryptMicros += payload.ElapsedMicroseconds;
            try
            {
                rows.AddRange(ReadInvoiceRows(payload.Payload, source.CustomerId, invoiceRef));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload.Payload);
            }
        }

        sw.Stop();
        return new VsecIndexTableLookup(rows, blobBytes, payloadBytes, decryptMicros + (long)(sw.Elapsed.TotalMilliseconds * 1000.0));
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, string>> ReadInvoiceRows(
        byte[] parquetBytes,
        string customerId,
        string? invoiceRef)
    {
        using var stream = new MemoryStream(parquetBytes, writable: false);
        using ParquetReader parquetReader = ParquetReader.CreateAsync(stream, leaveStreamOpen: true).GetAwaiter().GetResult();
        DataField[] fields = parquetReader.Schema.GetDataFields();
        var rows = new List<IReadOnlyDictionary<string, string>>();

        for (int groupIndex = 0; groupIndex < parquetReader.RowGroupCount; groupIndex++)
        {
            using ParquetRowGroupReader groupReader = parquetReader.OpenRowGroupReader(groupIndex);
            var columns = new Dictionary<string, Array>(StringComparer.OrdinalIgnoreCase);
            foreach (DataField field in fields)
            {
                DataColumn column = groupReader.ReadColumnAsync(field).GetAwaiter().GetResult();
                columns[field.Name] = column.Data;
            }

            if (!columns.TryGetValue("customer_id", out Array? customerColumn))
                throw new InvalidOperationException("Indexed8 invoice chunk has no customer_id column.");

            int rowCount = customerColumn.Length;
            for (int rowIndex = 0; rowIndex < rowCount; rowIndex++)
            {
                string currentCustomer = ValueToString(customerColumn.GetValue(rowIndex));
                if (!string.Equals(currentCustomer, customerId, StringComparison.OrdinalIgnoreCase))
                    continue;

                var row = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach ((string name, Array values) in columns)
                    row[name] = rowIndex < values.Length ? ValueToString(values.GetValue(rowIndex)) : "";

                if (invoiceRef is not null && !IsInvoiceMatch(row, invoiceRef))
                    continue;

                rows.Add(row);
            }
        }

        return rows;
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, string>> BuildSummaryRows(IReadOnlyList<IReadOnlyDictionary<string, string>> lineRows)
    {
        return lineRows
            .GroupBy(row => row.GetValueOrDefault("factuur_id", ""), StringComparer.OrdinalIgnoreCase)
            .Where(group => group.Key.Length > 0)
            .Select(group =>
            {
                IReadOnlyDictionary<string, string> first = group.First();
                decimal total = group.Sum(row => ParseMoney(row.GetValueOrDefault("bedrag_incl_btw", "0")));
                return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["customer_id"] = first.GetValueOrDefault("customer_id", ""),
                    ["factuur_id"] = first.GetValueOrDefault("factuur_id", ""),
                    ["factuur_nummer"] = first.GetValueOrDefault("factuur_nummer", ""),
                    ["factuur_datum"] = NormalizeDate(first.GetValueOrDefault("factuur_datum", "")),
                    ["status_betaling"] = first.GetValueOrDefault("status_betaling", ""),
                    ["totaal_incl_btw"] = total.ToString("0.00", CultureInfo.InvariantCulture),
                    ["line_count"] = group.Count().ToString(CultureInfo.InvariantCulture),
                    ["check_status"] = "OK",
                    ["check_reason"] = "geen afwijking in demo-controle"
                };
            })
            .ToList();
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, string>> BuildDetailRows(IReadOnlyList<IReadOnlyDictionary<string, string>> lineRows)
    {
        IReadOnlyDictionary<string, string> first = lineRows.First();
        decimal total = lineRows.Sum(row => ParseMoney(row.GetValueOrDefault("bedrag_incl_btw", "0")));
        var rows = new List<IReadOnlyDictionary<string, string>>
        {
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["record_type"] = "SUMMARY",
                ["customer_id"] = first.GetValueOrDefault("customer_id", ""),
                ["factuur_id"] = first.GetValueOrDefault("factuur_id", ""),
                ["factuur_nummer"] = first.GetValueOrDefault("factuur_nummer", ""),
                ["factuur_datum"] = NormalizeDate(first.GetValueOrDefault("factuur_datum", "")),
                ["vervaldatum"] = NormalizeDate(first.GetValueOrDefault("vervaldatum", "")),
                ["periode"] = Period(first),
                ["regel_type"] = "",
                ["omschrijving"] = "",
                ["aantal"] = "",
                ["bedrag_excl_btw"] = "",
                ["btw_percentage"] = "",
                ["bedrag_incl_btw"] = total.ToString("0.00", CultureInfo.InvariantCulture),
                ["status_betaling"] = first.GetValueOrDefault("status_betaling", ""),
                ["check_status"] = "OK",
                ["check_reason"] = "geen afwijking in demo-controle"
            }
        };

        rows.AddRange(lineRows.Select(row => new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["record_type"] = "LINE",
            ["customer_id"] = row.GetValueOrDefault("customer_id", ""),
            ["factuur_id"] = row.GetValueOrDefault("factuur_id", ""),
            ["factuur_nummer"] = row.GetValueOrDefault("factuur_nummer", ""),
            ["factuur_datum"] = NormalizeDate(row.GetValueOrDefault("factuur_datum", "")),
            ["vervaldatum"] = NormalizeDate(row.GetValueOrDefault("vervaldatum", "")),
            ["periode"] = Period(row),
            ["regel_type"] = row.GetValueOrDefault("regel_type", ""),
            ["omschrijving"] = row.GetValueOrDefault("omschrijving", ""),
            ["aantal"] = row.GetValueOrDefault("aantal", ""),
            ["bedrag_excl_btw"] = MoneyString(row.GetValueOrDefault("bedrag_excl_btw", "0")),
            ["btw_percentage"] = MoneyString(row.GetValueOrDefault("btw_percentage", "0")),
            ["bedrag_incl_btw"] = MoneyString(row.GetValueOrDefault("bedrag_incl_btw", "0")),
            ["status_betaling"] = row.GetValueOrDefault("status_betaling", ""),
            ["check_status"] = "OK",
            ["check_reason"] = "geen afwijking in demo-controle"
        }));

        return rows;
    }

    private static string BuildCsv(IReadOnlyList<IReadOnlyDictionary<string, string>> rows)
    {
        string[] columns =
        [
            "record_type",
            "customer_id",
            "factuur_id",
            "factuur_nummer",
            "factuur_datum",
            "vervaldatum",
            "periode",
            "regel_type",
            "omschrijving",
            "aantal",
            "bedrag_excl_btw",
            "btw_percentage",
            "bedrag_incl_btw",
            "status_betaling",
            "check_status",
            "check_reason"
        ];

        var builder = new System.Text.StringBuilder();
        AppendCsvLine(builder, columns);
        foreach (IReadOnlyDictionary<string, string> row in rows)
            AppendCsvLine(builder, columns.Select(column => row.GetValueOrDefault(column, "")));
        return builder.ToString();
    }

    private static void AppendCsvLine(System.Text.StringBuilder builder, IEnumerable<string> fields)
    {
        bool first = true;
        foreach (string field in fields)
        {
            if (!first)
                builder.Append(',');
            first = false;
            AppendCsvField(builder, field);
        }

        builder.AppendLine();
    }

    private static void AppendCsvField(System.Text.StringBuilder builder, string value)
    {
        bool quote = value.Contains(',', StringComparison.Ordinal)
            || value.Contains('"', StringComparison.Ordinal)
            || value.Contains('\n')
            || value.Contains('\r');
        if (!quote)
        {
            builder.Append(value);
            return;
        }

        builder.Append('"');
        builder.Append(value.Replace("\"", "\"\"", StringComparison.Ordinal));
        builder.Append('"');
    }

    private static bool IsInvoiceMatch(IReadOnlyDictionary<string, string> row, string invoiceRef)
    {
        string number = row.GetValueOrDefault("factuur_nummer", "");
        if (string.Equals(number, invoiceRef, StringComparison.OrdinalIgnoreCase))
            return true;

        string id = row.GetValueOrDefault("factuur_id", "");
        if (string.Equals(id, invoiceRef, StringComparison.OrdinalIgnoreCase))
            return true;

        string digits = DigitsOnly(invoiceRef);
        if (digits.Length == 0)
            return false;

        string invoiceId = digits.Length > 9 ? digits[^9..] : digits;
        return string.Equals(id, invoiceId.TrimStart('0'), StringComparison.OrdinalIgnoreCase)
            || string.Equals(id, invoiceId, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeCustomerId(string customerId)
    {
        string digits = DigitsOnly(customerId);
        if (digits.Length is 0 or > 8)
            throw new InvalidOperationException("Invalid customer_id for indexed8 invoice reader.");

        _ = int.Parse(digits, CultureInfo.InvariantCulture);
        return digits.PadLeft(8, '0');
    }

    private static string DigitsOnly(string value) => new(value.Where(char.IsDigit).ToArray());

    private static string ValueToString(object? value)
    {
        return value switch
        {
            null => "",
            DateTime date => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            DateOnly date => date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            decimal dec => dec.ToString("0.00", CultureInfo.InvariantCulture),
            double dbl => dbl.ToString("0.########", CultureInfo.InvariantCulture),
            float flt => flt.ToString("0.########", CultureInfo.InvariantCulture),
            IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
            _ => value.ToString() ?? ""
        };
    }

    private static string NormalizeDate(string value)
    {
        return DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime date)
            ? date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : value;
    }

    private static string Period(IReadOnlyDictionary<string, string> row)
    {
        string year = row.GetValueOrDefault("periode_jaar", "");
        string month = row.GetValueOrDefault("periode_maand", "");
        if (int.TryParse(month, NumberStyles.Integer, CultureInfo.InvariantCulture, out int monthInt))
            month = monthInt.ToString("D2", CultureInfo.InvariantCulture);
        return year.Length > 0 && month.Length > 0 ? year + "-" + month : "";
    }

    private static string MoneyString(string value) => ParseMoney(value).ToString("0.00", CultureInfo.InvariantCulture);

    private static decimal ParseMoney(string value)
    {
        return decimal.TryParse(value, NumberStyles.Number | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out decimal parsed)
            ? parsed
            : 0m;
    }

    private static int ParseInt(string value)
    {
        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            ? parsed
            : -1;
    }

    private static long ParseLong(string value)
    {
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : 0L;
    }

    private readonly record struct CustomerSource(
        string CustomerId,
        int ChunkFirst,
        int ChunkLast,
        long BlobBytes,
        long PayloadBytes,
        long ElapsedMicroseconds);

    private sealed class CustomerLocatorCatalog
    {
        [JsonPropertyName("shards")]
        public List<CustomerLocatorShard> Shards { get; set; } = [];
    }

    private sealed class CustomerLocatorShard
    {
        [JsonPropertyName("pack_name")]
        public string PackName { get; set; } = "";

        [JsonPropertyName("first_customer_id")]
        public string FirstCustomerId { get; set; } = "";

        [JsonPropertyName("last_customer_id")]
        public string LastCustomerId { get; set; } = "";

        [JsonPropertyName("relative_pack_dir")]
        public string RelativePackDir { get; set; } = "";
    }
}
