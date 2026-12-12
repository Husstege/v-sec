using System.Globalization;

namespace Vsec.Apps.DataLense;

internal static class DataLenseCityLexicon
{
    public static void AddVsecProjectedCities(Dictionary<string, string> entries)
    {
        try
        {
            var reader = new VsecIndexPackReader();
            VsecIndexTableLookup lookup = reader.ReadCsvRows(
                DataLenseLabPacks.CustomersByCity256Kb,
                int.MaxValue,
                DataLenseLabPacks.LabHardwareContextHex);

            foreach (IReadOnlyDictionary<string, string> row in lookup.Rows)
            {
                if (!row.TryGetValue("city", out string? city) || string.IsNullOrWhiteSpace(city))
                    continue;

                AddCity(entries, city, city);
                AddCity(entries, city.Replace("-", " ", StringComparison.Ordinal), city);
                AddCity(entries, city.Replace("'", string.Empty, StringComparison.Ordinal), city);
            }
        }
        catch (Exception)
        {
            // A missing or locked VSEC projection must not break startup; fixed aliases remain available.
        }
    }

    private static void AddCity(Dictionary<string, string> entries, string alias, string city)
    {
        string clean = alias.Trim().ToLower(CultureInfo.InvariantCulture);
        if (clean.Length > 0)
            entries.TryAdd(clean, city);
    }
}
