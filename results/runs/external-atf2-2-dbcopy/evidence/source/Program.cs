using System.Security.Cryptography;
using System.Text.Json;
using Vsec.Apps.DataLense;

string mode=args[0], layout=args[1];
string Secret(string name) => File.ReadAllText(Path.Combine("private",layout+"-"+name));
string PathFor(string id) => Path.Combine(mode=="build"?"store":"copy",layout,id);
if (mode=="build")
{
    byte[] context=RandomNumberGenerator.GetBytes(28);
    string hex=Convert.ToHexString(context);
    File.WriteAllText("private/"+layout+"-context",hex);
    var cells=JsonSerializer.Deserialize<Cell[]>(File.ReadAllText("private/truth.json"))!;
    RandomNumberGenerator.Shuffle(cells.AsSpan());
    var mapping=new Dictionary<string,string>();
    foreach (var cell in cells)
    {
        string id=Guid.NewGuid().ToString("N"), path=PathFor(id);
        mapping.Add($"{cell.invoice}/{cell.field}",id);
        string csv=$"field,value\n{cell.field},{cell.value}\n";
        VsecIndexPackWriter.WriteSingleChunkCsvPack(path,$"invoice_{cell.invoice}_{cell.field}.csv",csv,hex);
        if (layout=="sealed")
        {
            string json=Path.Combine(path,"vsecmedia-manifest.json");
            var encrypted=VsecChunkCrypto.EncryptSinglePayload(File.ReadAllBytes(json),context);
            File.WriteAllBytes(Path.Combine(path,"vsecmedia-manifest.blob"),encrypted);
            File.Delete(json); // generated staging tree, before the backup
        }
    }
    File.WriteAllText("private/"+layout+"-map",JsonSerializer.Serialize(mapping));
}
else if (mode=="release")
{
    var map=JsonSerializer.Deserialize<Dictionary<string,string>>(Secret("map"))!;
    string id=map["427/status"],hex=Secret("context");
    Environment.SetEnvironmentVariable("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX",hex);
    // Preserve the copy. Upstream writer emits a UTF-8 BOM; the reader's JSON byte parser rejects it.
    string pack=PathFor(id),view=Path.Combine("private",layout+"-read");
    Directory.CreateDirectory(view);
    Directory.CreateSymbolicLink(Path.Combine(view,"chunks"),Path.GetFullPath(Path.Combine(pack,"chunks")));
    bool sealedManifest=layout=="sealed";
    string manifestName=sealedManifest?"vsecmedia-manifest.blob":"vsecmedia-manifest.json";
    byte[] bytes=File.ReadAllBytes(Path.Combine(pack,manifestName));
    byte[] context=Convert.FromHexString(hex);
    if(sealedManifest) bytes=VsecChunkCrypto.DecryptSinglePayload(bytes,context);
    if(!bytes.AsSpan().StartsWith(new byte[]{0xef,0xbb,0xbf})) throw new InvalidDataException("Expected UTF-8 BOM");
    bytes=bytes[3..];
    if(sealedManifest) bytes=VsecChunkCrypto.EncryptSinglePayload(bytes,context);
    File.WriteAllBytes(Path.Combine(view,manifestName),bytes);
    var result=new VsecIndexPackReader().LookupCsvKey(view,"status",hex);
    Console.WriteLine(JsonSerializer.Serialize(new {invoice=427,field="status",value=result.Fields["value"],
        observed_pack=id, result.BlobBytes,result.PayloadDataBytes}));
}
else throw new ArgumentException();
record Cell(int invoice,string field,string value);
