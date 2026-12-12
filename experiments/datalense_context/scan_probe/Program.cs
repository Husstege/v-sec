// Observer probe for part A of docs/DATALENSE_CONTEXT_PROTOCOL.md: reads every pack folder under a store with a given
// context, without knowing which invoice or field a pack holds; tries each field name as the CSV key.
//   scan <store> <contextHex>   prints [{pack, field, value}] for every pack that opens; errors are counted only
using System.Text.Json;
using Vsec.Apps.DataLense;

string store = args[1], hex = args[2];
Environment.SetEnvironmentVariable("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX", hex);
var rows = new List<object>();
int refused = 0;
foreach (string dir in Directory.GetDirectories(store))
{
    bool opened = false;
    foreach (string field in new[] { "status", "amount", "iban" })
    {
        try
        {
            var r = new VsecIndexPackReader().LookupCsvKey(dir, field, hex);
            if (r.Fields.TryGetValue("value", out string? value))
            {
                rows.Add(new { pack = Path.GetFileName(dir), field, value });
                opened = true;
                break;
            }
        }
        catch (Exception)
        {
        }
    }
    if (!opened) refused++;
}
Console.WriteLine(JsonSerializer.Serialize(new { opened = rows, refused }));
