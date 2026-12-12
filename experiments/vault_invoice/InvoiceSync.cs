using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Mother.UI3;

public sealed class InvoiceSync
{
    private sealed record Plan(Dictionary<string,string> Hashes, Dictionary<string,string> Contexts);
    private sealed record Invoice(int invoice, string status, string amount, string iban);
    public string Root { get; }
    public string Drop => Path.Combine(Root, "sleepmap");
    private readonly string _writer;
    private readonly Plan _plan;
    private static readonly string[] Fields = ["status", "amount", "iban"];
    private InvoiceSync(string root, string writer, Plan plan) =>
        (Root, _writer, _plan) = (Path.GetFullPath(root), Path.GetFullPath(writer), plan);

    public static InvoiceSync Load(string root, string writer) =>
        new(root, writer, JsonSerializer.Deserialize<Plan>(Console.ReadLine() ?? "") ?? throw new InvalidDataException("Lege importopdracht."));

    private static void Regular(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Een gekoppeld pad valt buiten de proef.");
    }
    private static string Digest(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    public void Import()
    {
        Regular(Root);
        Regular(Drop);
        string scratch = Path.Combine(Root, "scratch");
        string pending = Path.Combine(scratch, "pending");
        string vault = Path.Combine(Root, "vault");
        var expectedNames = Enumerable.Range(427,32).Select(n => $"factuur-{n}.json").ToHashSet(StringComparer.Ordinal);
        if (!expectedNames.SetEquals(Directory.GetFileSystemEntries(Drop).Select(Path.GetFileName))
            || !expectedNames.SetEquals(_plan.Hashes.Keys) || _plan.Contexts.Count != 96)
            throw new InvalidDataException("Er moeten precies 32 facturen van deze run in de sleepmap staan.");
        if (Directory.Exists(pending) || Directory.Exists(vault)) throw new IOException("Deze run is al gebruikt.");
        var inputs = new List<(string Name, Invoice Invoice)>();
        foreach (string name in expectedNames.Order())
        {
            string path = Path.Combine(Drop, name);
            Regular(path);
            if (new FileInfo(path).Length > 4096) throw new InvalidDataException("Te grote proeffactuur.");
            byte[] data = File.ReadAllBytes(path);
            if (Digest(data) != _plan.Hashes[name]) throw new InvalidDataException("Onbekende of gewijzigde proeffactuur: " + name);
            using var json = JsonDocument.Parse(data);
            string[] keys = json.RootElement.EnumerateObject().Select(p => p.Name).Order().ToArray();
            if (!keys.SequenceEqual(new[]{"amount","iban","invoice","status"})) throw new InvalidDataException("Ongeldige factuurvelden.");
            var inv = json.RootElement.Deserialize<Invoice>() ?? throw new InvalidDataException("Lege factuur.");
            if (name != $"factuur-{inv.invoice}.json" || new[]{inv.status,inv.amount,inv.iban}.Any(
                s => s == null || !Regex.IsMatch(s, @"\A[A-Z0-9_-]{20,100}\z")))
                throw new InvalidDataException("Ongeldige testwaarde.");
            inputs.Add((name, inv));
        }
        Regular(scratch);
        Directory.CreateDirectory(pending);
        var index = new Dictionary<string,string>();
        foreach (var (_, inv) in inputs)
        {
            string[] values = [inv.status, inv.amount, inv.iban];
            for (int i = 0; i < Fields.Length; i++)
            {
                string unit = $"R00{i+1}/{inv.invoice:D4}";
                string folder = "vsec_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
                string csv = Path.Combine(scratch, $"invoice_{inv.invoice}_{Fields[i]}.csv");
                try
                {
                    File.WriteAllText(csv, $"invoice,field,value\n{inv.invoice},{Fields[i]},{values[i]}\n", new UTF8Encoding(false));
                    var start = new ProcessStartInfo("dotnet") { UseShellExecute=false, CreateNoWindow=true,
                        RedirectStandardInput=true, RedirectStandardOutput=true, RedirectStandardError=true };
                    foreach (string arg in new[]{_writer,"pack-fast-v12",csv,Path.Combine(pending,folder),
                             "--hardware-context-stdin","--seal-manifest","--chunk-kb","256"}) start.ArgumentList.Add(arg);
                    using var proc = Process.Start(start) ?? throw new IOException("Packwriter is niet gestart.");
                    var stdout = proc.StandardOutput.ReadToEndAsync();
                    var stderr = proc.StandardError.ReadToEndAsync();
                    proc.StandardInput.WriteLine(_plan.Contexts[unit]);
                    proc.StandardInput.Close();
                    if (!proc.WaitForExit(120000)) { proc.Kill(true); throw new TimeoutException("Packwriter timeout."); }
                    Task.WaitAll(stdout, stderr);
                    if (proc.ExitCode != 0 || !File.Exists(Path.Combine(pending,folder,"vsecmedia-manifest.blob")))
                        throw new IOException("Pack schrijven mislukt voor " + unit);
                    index.Add(unit, folder);
                }
                finally { if (File.Exists(csv)) File.Delete(csv); }
            }
        }
        Directory.Move(pending, vault);
        foreach (var (name, _) in inputs)
        {
            string path = Path.Combine(Drop, name);
            Regular(path);
            if (Digest(File.ReadAllBytes(path)) != _plan.Hashes[name]) throw new IOException("Invoer gewijzigd tijdens Sync.");
            File.Delete(path);
        }
        File.WriteAllText(Path.Combine(Root,"import.json"), JsonSerializer.Serialize(new { index, hashes = _plan.Hashes,
            route = "ConsumerVaultControl.SyncVisibleVaultFolder", files = inputs.Count }));
    }
}
