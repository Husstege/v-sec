using System.Globalization;
using System.IO;

namespace Vsec.Apps.DataLense;

internal static class InvoiceShardIndex
{
    public static bool TryReadSummary(
        string customerId,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        int take,
        out VsecIndexTableLookup lookup)
    {
        string normalized = NormalizeCustomerId(customerId);
        string packDir = DataLenseLabPacks.InvoiceSummaryShard(normalized);
        if (!Directory.Exists(packDir))
        {
            lookup = new VsecIndexTableLookup([], 0, 0, 0);
            return false;
        }

        VsecIndexTableLookup shard = reader.ReadCsvRows(packDir, int.MaxValue, hardwareContextHex);
        IReadOnlyList<IReadOnlyDictionary<string, string>> rows = shard.Rows
            .Where(row => string.Equals(row.GetValueOrDefault("customer_id", ""), normalized, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(row => row.GetValueOrDefault("factuur_datum", ""))
            .ThenByDescending(row => ParseLong(row.GetValueOrDefault("factuur_id", "0")))
            .Take(take)
            .ToList();

        lookup = new VsecIndexTableLookup(rows, shard.BlobBytes, shard.PayloadDataBytes, shard.ElapsedMicroseconds);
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
        string normalized = NormalizeCustomerId(customerId);
        string normalizedInvoice = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
        string packDir = DataLenseLabPacks.InvoiceDetailShard(normalized);
        if (!Directory.Exists(packDir))
        {
            lookup = new VsecIndexTableLookup([], 0, 0, 0);
            return false;
        }

        VsecIndexTableLookup shard = reader.ReadCsvRows(packDir, int.MaxValue, hardwareContextHex);
        IReadOnlyList<IReadOnlyDictionary<string, string>> rows = shard.Rows
            .Where(row =>
                string.Equals(row.GetValueOrDefault("customer_id", ""), normalized, StringComparison.OrdinalIgnoreCase)
                && IsInvoiceMatch(row, normalizedInvoice))
            .Take(take)
            .ToList();

        lookup = new VsecIndexTableLookup(rows, shard.BlobBytes, shard.PayloadDataBytes, shard.ElapsedMicroseconds);
        return true;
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
            throw new InvalidOperationException("Invalid customer_id for invoice shard.");

        _ = int.Parse(digits, CultureInfo.InvariantCulture);
        return digits.PadLeft(8, '0');
    }

    private static long ParseLong(string? value)
    {
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : 0L;
    }
}
