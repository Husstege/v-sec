using System.Diagnostics;
using System.IO;

namespace Vsec.Bootstrapper
{
    // Spawnt de tijdelijk geextraheerde runtime-exe vanuit host %TEMP%.
    internal static class RuntimeLauncher
    {
        internal static int Launch(string runtimeExePath, string vsecBlobPath)
        {
            if (!File.Exists(runtimeExePath))
                throw new RuntimeBlobException(
                    $"Runtime-exe niet gevonden: {runtimeExePath}");

            var psi = new ProcessStartInfo
            {
                FileName = runtimeExePath,
                Arguments = $"\"{vsecBlobPath}\"",
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(runtimeExePath) ?? string.Empty,
            };

            using var process = Process.Start(psi)
                ?? throw new RuntimeBlobException("Process.Start retourneerde null.");

            process.WaitForExit();
            return process.ExitCode;
        }
    }
}
