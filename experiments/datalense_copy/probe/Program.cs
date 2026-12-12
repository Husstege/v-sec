// Probe for docs/DATALENSE_SEALED_MANIFEST_PROTOCOL.md. Compiled once against the original writer and once against
// the repaired one; the reader is always the unchanged snapshot reader.
//   build <store> <cells.json> <contextHex> <map.json>   writes one pack per cell, in random order and with random ids
//   read  <store> <map.json>                             looks every pack up through the reader (context from the env)
//   bom   <store> <contextHex>                           whether each manifest, opened with the context, starts with a BOM
using System.Security.Cryptography;
using System.Text.Json;
using Vsec.Apps.DataLense;

string mode = args[0], store = args[1];
if (mode == "build")
{
    var cells = JsonSerializer.Deserialize<Cell[]>(File.ReadAllText(args[2]))!;
    RandomNumberGenerator.Shuffle(cells.AsSpan());
    var map = new Dictionary<string, string>();
    foreach (var cell in cells)
    {
        string id = Guid.NewGuid().ToString("N");
        map[$"{cell.invoice}/{cell.field}"] = id;
        VsecIndexPackWriter.WriteSingleChunkCsvPack(Path.Combine(store, id), $"invoice_{cell.invoice}_{cell.field}.csv",
            $"field,value\n{cell.field},{cell.value}\n", args[3]);
    }
    File.WriteAllText(args[4], JsonSerializer.Serialize(map));
}
else if (mode == "read")
{
    var map = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(args[2]))!;
    string hex = Environment.GetEnvironmentVariable("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX")!;
    var rows = new List<object>();
    foreach (var (key, id) in map)
    {
        string field = key.Split('/')[1];
        try
        {
            var r = new VsecIndexPackReader().LookupCsvKey(Path.Combine(store, id), field, hex);
            rows.Add(new { key, ok = true, value = r.Fields["value"], blob_bytes = r.BlobBytes });
        }
        catch (Exception e)
        {
            rows.Add(new { key, ok = false, value = (string?)null, error = e.GetType().Name + ": " + e.Message });
        }
    }
    Console.WriteLine(JsonSerializer.Serialize(rows));
}
else if (mode == "bom")
{
    byte[] context = Convert.FromHexString(args[2]);
    var rows = new List<object>();
    foreach (string dir in Directory.GetDirectories(store))
    {
        string json = Path.Combine(dir, "vsecmedia-manifest.json"), blob = Path.Combine(dir, "vsecmedia-manifest.blob");
        byte[] bytes = File.Exists(json) ? File.ReadAllBytes(json) : VsecChunkCrypto.DecryptSinglePayload(File.ReadAllBytes(blob), context);
        rows.Add(new { id = Path.GetFileName(dir), sealed_manifest = !File.Exists(json),
                       bom = bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) });
    }
    Console.WriteLine(JsonSerializer.Serialize(rows));
}
else throw new ArgumentException(mode);

record Cell(int invoice, string field, string value);
