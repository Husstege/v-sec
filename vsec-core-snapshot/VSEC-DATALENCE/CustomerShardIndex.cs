using System.Globalization;
using System.IO;

namespace Vsec.Apps.DataLense;

internal static class CustomerShardIndex
{
    public static bool TryRead(
        string customerId,
        VsecIndexPackReader reader,
        string hardwareContextHex,
        out VsecIndexLookup lookup)
    {
        string normalized = NormalizeCustomerId(customerId);
        string packDir = DataLenseLabPacks.CustomerShard25k(normalized);
        if (!Directory.Exists(packDir))
        {
            lookup = new VsecIndexLookup(new Dictionary<string, string>(), 0, 0, 0);
            return false;
        }

        lookup = reader.LookupCsvFields(
            packDir,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["customer_id"] = normalized
            },
            hardwareContextHex);
        return lookup.Fields.Count > 0;
    }

    private static string NormalizeCustomerId(string customerId)
    {
        string digits = new(customerId.Where(char.IsDigit).ToArray());
        if (digits.Length is 0 or > 8)
            throw new InvalidOperationException("Invalid customer_id for customer shard.");

        _ = int.Parse(digits, CultureInfo.InvariantCulture);
        return digits.PadLeft(8, '0');
    }
}
