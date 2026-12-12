// Probe for docs/DATALENSE_MUTABLE_STORE_PROTOCOL.md. Compiled once per version of VsecMutableTextStore.cs.
// The lab root and context come from DL_LAB_ROOT and DL_LAB_CONTEXT (see LabPacks.cs).
//   append <store> <lines.json>   appends each line through VsecMutableTextStore.AppendLine
//   read   <store>                prints the text the store returns, as JSON, and whether Exists says true
//   bom    <store>                whether the manifest, opened with the context where sealed, starts with a BOM
using System.Text.Json;
using Vsec.Apps.DataLense;

string mode = args[0], store = args[1];
if (mode == "append")
{
    foreach (string line in JsonSerializer.Deserialize<string[]>(File.ReadAllText(args[2]))!)
        VsecMutableTextStore.AppendLine(store, line);
}
else if (mode == "read")
{
    Console.WriteLine(JsonSerializer.Serialize(new { exists = VsecMutableTextStore.Exists(store), text = VsecMutableTextStore.ReadAllText(store) }));
}
else if (mode == "bom")
{
    string dir = Path.Combine(DataLenseLabPacks.LabRoot, "vsec_mutable_" + store);
    string json = Path.Combine(dir, "vsecmedia-manifest.json"), blob = Path.Combine(dir, "vsecmedia-manifest.blob");
    byte[] bytes = File.Exists(json) ? File.ReadAllBytes(json)
        : VsecChunkCrypto.DecryptSinglePayload(File.ReadAllBytes(blob), Convert.FromHexString(DataLenseLabPacks.LabHardwareContextHex));
    Console.WriteLine(JsonSerializer.Serialize(new { sealed_manifest = !File.Exists(json),
        bom = bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) }));
}
else throw new ArgumentException(mode);
