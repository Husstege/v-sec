// The test runtime of the product-key acceptance run (T4, T9): packed into runtime.blob in place of the Master UI.
// When the starter has decrypted runtime.blob and started it, it writes a marker (VSEC_PRODUCT_TEST_MARKER) with its
// own folder and arguments; with VSEC_PRODUCT_TEST_WAIT=<seconds> it then waits, so that T9 can stop the starter.
using System.Text.Json;

string? marker = Environment.GetEnvironmentVariable("VSEC_PRODUCT_TEST_MARKER");
if (!string.IsNullOrEmpty(marker))
    File.WriteAllText(marker, JsonSerializer.Serialize(new
    {
        started_utc = DateTime.UtcNow.ToString("O"),
        folder = AppContext.BaseDirectory,
        args,
        pid = Environment.ProcessId,
    }));
if (int.TryParse(Environment.GetEnvironmentVariable("VSEC_PRODUCT_TEST_WAIT"), out int wait) && wait > 0)
    Thread.Sleep(TimeSpan.FromSeconds(wait));
return 0;
