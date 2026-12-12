using System.Diagnostics;
using System.Text.Json;
using System.Security.Cryptography;

sealed class NativeManifestRelay : IDisposable
{
    private readonly Process process;

    public NativeManifestRelay(
        string file, string dataset, uint version, long blockStart, int blockBytes,
        IEnumerable<(int Slot, byte[] Key)> grants)
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("VSEC_PQ_PYTHON")
            ?? throw new InvalidOperationException("Set VSEC_PQ_PYTHON."))
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true,
        };
        start.ArgumentList.Add("-B");
        start.ArgumentList.Add(Environment.GetEnvironmentVariable("VSEC_PQ_RELAY")
            ?? throw new InvalidOperationException("Set VSEC_PQ_RELAY."));
        process = Process.Start(start) ?? throw new InvalidOperationException("Could not start the manifest relay.");
        try
        {
            var keys = new List<object>();
            foreach (var (slot, key) in grants)
            {
                keys.Add(new { slot, key_hex = Convert.ToHexString(key) });
                CryptographicOperations.ZeroMemory(key);
            }
            if (!Exchange(new { file, dataset, version, block_start = blockStart, block_bytes = blockBytes, keys })
                    .GetProperty("ready").GetBoolean())
                throw new InvalidDataException("Manifest relay initialization failed.");
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public byte[] Release(int slot) => Convert.FromHexString(
        Exchange(new { operation = "release", slot }).GetProperty("key_hex").GetString()!);

    // Single read: the manifest check hashes exactly the ciphertext the reader will decrypt.
    public byte[] Release(int slot, byte[] ciphertext) => Convert.FromHexString(
        Exchange(new { operation = "release", slot, blob_hex = Convert.ToHexString(ciphertext) })
            .GetProperty("key_hex").GetString()!);

    public JsonElement Meter() => Exchange(new { operation = "meter" });

    private JsonElement Exchange<T>(T request)
    {
        process.StandardInput.WriteLine(JsonSerializer.Serialize(request));
        process.StandardInput.Flush();
        using var response = JsonDocument.Parse(process.StandardOutput.ReadLine()
            ?? throw new InvalidDataException("Manifest relay ended before responding."));
        return response.RootElement.Clone();
    }

    public void Dispose()
    {
        process.StandardInput.Close();
        if (!process.WaitForExit(5_000))
        {
            process.Kill();
            process.WaitForExit();
        }
        process.Dispose();
    }
}
