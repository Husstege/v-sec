using System.Globalization;
using System.IO;

namespace Vsec.Apps.DataLense;

internal sealed record InvoiceDetailChunkLocation(
    int RowGroup,
    int ChunkFirst,
    int ChunkLast,
    long ByteStart,
    long ByteEndExclusive,
    string CustomerMin,
    string CustomerMax,
    string InvoiceIdMin,
    string InvoiceIdMax,
    long BlobBytes,
    long PayloadBytes,
    long ElapsedMicroseconds);

internal static class InvoiceDetailChunkLocatorIndex
{
    public static bool TryFind(
        string customerId,
        string invoiceRef,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        out InvoiceDetailChunkLocation location)
    {
        location = new InvoiceDetailChunkLocation(0, 0, 0, 0, 0, "", "", "", "", 0, 0, 0);

        string packDir = DataLenseLabPacks.InvoiceDetailChunkLocator16Mb;
        if (!VsecIndexPackReader.ManifestExists(packDir))
            return false;

        string normalizedCustomer = NormalizeCustomerId(customerId);
        string normalizedInvoice = MicroLlemIndexBuilder.NormalizeInvoiceRef(invoiceRef);
        string invoiceDigits = ExtractInvoiceIdDigits(normalizedInvoice);
        long invoiceId = long.TryParse(invoiceDigits, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            ? parsed
            : -1;

        VsecIndexTableLookup lookup = reader.ReadCsvRows(packDir, int.MaxValue, hardwareContextHex);
        foreach (IReadOnlyDictionary<string, string> row in lookup.Rows)
        {
            string customerMin = row.GetValueOrDefault("customer_id_min", "");
            string customerMax = row.GetValueOrDefault("customer_id_max", "");
            if (string.CompareOrdinal(normalizedCustomer, customerMin) < 0
                || string.CompareOrdinal(normalizedCustomer, customerMax) > 0)
            {
                continue;
            }

            bool invoiceMatch = false;
            if (invoiceId >= 0
                && long.TryParse(row.GetValueOrDefault("factuur_id_min", ""), NumberStyles.Integer, CultureInfo.InvariantCulture, out long minId)
                && long.TryParse(row.GetValueOrDefault("factuur_id_max", ""), NumberStyles.Integer, CultureInfo.InvariantCulture, out long maxId)
                && invoiceId >= minId
                && invoiceId <= maxId)
            {
                invoiceMatch = true;
            }

            if (!invoiceMatch
                && normalizedInvoice.StartsWith("TN-", StringComparison.OrdinalIgnoreCase)
                && string.CompareOrdinal(normalizedInvoice, row.GetValueOrDefault("factuur_nummer_min", "")) >= 0
                && string.CompareOrdinal(normalizedInvoice, row.GetValueOrDefault("factuur_nummer_max", "")) <= 0)
            {
                invoiceMatch = true;
            }

            if (!invoiceMatch)
                continue;

            location = new InvoiceDetailChunkLocation(
                ParseInt(row, "row_group"),
                ParseInt(row, "chunk_first"),
                ParseInt(row, "chunk_last"),
                ParseLong(row, "byte_start"),
                ParseLong(row, "byte_end_exclusive"),
                customerMin,
                customerMax,
                row.GetValueOrDefault("factuur_id_min", ""),
                row.GetValueOrDefault("factuur_id_max", ""),
                lookup.BlobBytes,
                lookup.PayloadDataBytes,
                lookup.ElapsedMicroseconds);
            return true;
        }

        return false;
    }

    private static int ParseInt(IReadOnlyDictionary<string, string> row, string key) =>
        int.Parse(row.GetValueOrDefault(key, "0"), NumberStyles.Integer, CultureInfo.InvariantCulture);

    private static long ParseLong(IReadOnlyDictionary<string, string> row, string key) =>
        long.Parse(row.GetValueOrDefault(key, "0"), NumberStyles.Integer, CultureInfo.InvariantCulture);

    private static string NormalizeCustomerId(string customerId)
    {
        string digits = new(customerId.Where(char.IsDigit).ToArray());
        if (digits.Length is 0 or > 8)
            throw new InvalidOperationException("Invalid customer_id for invoice chunk locator.");

        _ = int.Parse(digits, CultureInfo.InvariantCulture);
        return digits.PadLeft(8, '0');
    }

    private static string ExtractInvoiceIdDigits(string invoiceRef)
    {
        string[] parts = invoiceRef.Split('-', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length > 0)
        {
            string tailDigits = new(parts[^1].Where(char.IsDigit).ToArray());
            if (tailDigits.Length > 0)
                return tailDigits;
        }

        return new string(invoiceRef.Where(char.IsDigit).ToArray());
    }
}
