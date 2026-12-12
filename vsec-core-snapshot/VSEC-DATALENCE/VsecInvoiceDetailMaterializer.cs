using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

namespace Vsec.Apps.DataLense;

internal sealed record VsecInvoiceDetailMaterializeResult(
    bool Materialized,
    string Intent,
    string ExactPackDir,
    string SourcePackDir,
    int Rows,
    long BlobBytes,
    long PayloadBytes,
    long ElapsedMicroseconds,
    string Message);

internal sealed class VsecInvoiceDetailMaterializer
{
    private static readonly string[] DetailColumns =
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

    public bool TryMaterialize(
        string role,
        string customerId,
        string invoiceRef,
        VsecIndexPackReader reader,
        out VsecInvoiceDetailMaterializeResult result)
    {
        var sw = Stopwatch.StartNew();
        string normalizedCustomer = NormalizeCustomerId(customerId);
        string normalizedInvoice = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
        string detailKey = MicroLlemIndexBuilder.InvoiceDetailKey(normalizedCustomer, normalizedInvoice);
        string exactPackDir = DataLenseLabPacks.InvoiceDetail256Kb(normalizedCustomer, detailKey);

        if (File.Exists(Path.Combine(exactPackDir, "vsecmedia-manifest.json")))
        {
            sw.Stop();
            result = new VsecInvoiceDetailMaterializeResult(
                false,
                "invoice_detail_by_id",
                exactPackDir,
                "",
                0,
                0,
                0,
                (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
                "Exact invoice-detail projection already exists.");
            return true;
        }

        string sourcePackDir = DataLenseLabPacks.InvoiceDetailShard(normalizedCustomer);
        if (InvoiceIndexed8Reader.TryMaterializeDetail(
            role,
            normalizedCustomer,
            normalizedInvoice,
            exactPackDir,
            reader,
            DataLenseLabPacks.LabHardwareContextHex,
            out VsecInvoiceDetailMaterializeResult indexed8Result))
        {
            result = indexed8Result;
            return true;
        }

        if (!Directory.Exists(sourcePackDir))
        {
            if (InvoiceDetailChunkLocatorIndex.TryFind(
                normalizedCustomer,
                normalizedInvoice,
                reader,
                DataLenseLabPacks.LabHardwareContextHex,
                out InvoiceDetailChunkLocation location))
            {
                sw.Stop();
                result = new VsecInvoiceDetailMaterializeResult(
                    false,
                    "invoice_detail_chunk_locator_found",
                    exactPackDir,
                    DataLenseLabPacks.InvoiceDetailChunkLocator16Mb,
                    0,
                    location.BlobBytes,
                    location.PayloadBytes,
                    (long)(sw.Elapsed.TotalMilliseconds * 1000.0) + location.ElapsedMicroseconds,
                    "VSEC locator found row_group "
                    + location.RowGroup.ToString(CultureInfo.InvariantCulture)
                    + ", chunks "
                    + location.ChunkFirst.ToString(CultureInfo.InvariantCulture)
                    + "-"
                    + location.ChunkLast.ToString(CultureInfo.InvariantCulture)
                    + ". The detail source is located without detail-sharding; the Parquet chunk-window reader is the remaining extraction step.");
                return false;
            }

            sw.Stop();
            result = new VsecInvoiceDetailMaterializeResult(
                false,
                "invoice_detail_materializer_missing_source",
                exactPackDir,
                sourcePackDir,
                0,
                0,
                0,
                (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
                "No VSEC detail source range is present for this customer.");
            return false;
        }

        VsecIndexTableLookup sourceLookup = reader.ReadCsvRows(
            sourcePackDir,
            int.MaxValue,
            DataLenseLabPacks.LabHardwareContextHex);

        IReadOnlyList<IReadOnlyDictionary<string, string>> rows = sourceLookup.Rows
            .Where(row =>
                string.Equals(row.GetValueOrDefault("customer_id", ""), normalizedCustomer, StringComparison.OrdinalIgnoreCase)
                && IsInvoiceMatch(row, normalizedInvoice))
            .ToList();

        if (rows.Count == 0)
        {
            sw.Stop();
            result = new VsecInvoiceDetailMaterializeResult(
                false,
                "invoice_detail_materializer_missing_invoice",
                exactPackDir,
                sourcePackDir,
                0,
                sourceLookup.BlobBytes,
                sourceLookup.PayloadDataBytes,
                (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
                "VSEC detail source range is present, but the requested invoice was not found in that range.");
            return false;
        }

        string csvText = BuildInvoiceDetailCsv(rows);
        VsecIndexPackWriter.WriteSingleChunkCsvPack(
            exactPackDir,
            "invoice_detail_" + normalizedCustomer + "_" + detailKey + ".csv",
            csvText,
            DataLenseLabPacks.LabHardwareContextHex);

        sw.Stop();
        MicroLlemAuditLog.AppendInvoiceDetailMaterialized(
            role,
            normalizedCustomer,
            normalizedInvoice,
            sourcePackDir,
            exactPackDir,
            rows.Count);

        result = new VsecInvoiceDetailMaterializeResult(
            true,
            "invoice_detail_materialized_from_vsec_range",
            exactPackDir,
            sourcePackDir,
            rows.Count,
            sourceLookup.BlobBytes,
            sourceLookup.PayloadDataBytes,
            (long)(sw.Elapsed.TotalMilliseconds * 1000.0),
            "Materialized exact invoice-detail projection from one VSEC source range.");
        return true;
    }

    private static string BuildInvoiceDetailCsv(IReadOnlyList<IReadOnlyDictionary<string, string>> rows)
    {
        var builder = new StringBuilder();
        AppendCsvLine(builder, DetailColumns);
        foreach (IReadOnlyDictionary<string, string> row in rows)
            AppendCsvLine(builder, DetailColumns.Select(column => row.GetValueOrDefault(column, "")));
        return builder.ToString();
    }

    private static void AppendCsvLine(StringBuilder builder, IEnumerable<string> fields)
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

    private static void AppendCsvField(StringBuilder builder, string value)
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

        string digits = new(invoiceRef.Where(char.IsDigit).ToArray());
        return digits.Length > 0 && string.Equals(id, digits, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeCustomerId(string customerId)
    {
        string digits = new(customerId.Where(char.IsDigit).ToArray());
        if (digits.Length is 0 or > 8)
            throw new InvalidOperationException("Invalid customer_id for invoice detail materializer.");

        _ = int.Parse(digits, CultureInfo.InvariantCulture);
        return digits.PadLeft(8, '0');
    }
}
