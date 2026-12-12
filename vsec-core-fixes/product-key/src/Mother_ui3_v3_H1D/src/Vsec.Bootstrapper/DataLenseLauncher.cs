using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Vsec.ProductKey;

namespace Vsec.Bootstrapper
{
    // Starts DataLense as a direct child and hands it the storage context through its standard input (ContextHandoff).
    // Only non-secret settings go into the child's environment; a context variable set by anyone else is removed.
    internal static class DataLenseLauncher
    {
        internal static string AppPath(string uxRoot) =>
            Path.Combine(uxRoot, "DataLens", "app", "Vsec.Apps.DataLense.SandboxHost.exe");

        internal static Process Start(string uxRoot, byte[] storageContext, IReadOnlyList<string> forwardedArgs)
        {
            string exe = AppPath(uxRoot);
            var psi = new ProcessStartInfo(exe)
            {
                WorkingDirectory = Path.GetDirectoryName(exe) ?? string.Empty,
            };
            foreach (string a in forwardedArgs)
                psi.ArgumentList.Add(a);
            psi.Environment.Remove("VSEC_DATALENSE_HARDWARE_CONTEXT_HEX");
            psi.Environment["VSEC_DATALENSE_LAB_ROOT"] = Path.Combine(uxRoot, "DataLens", "runtime", "lab");
            psi.Environment["VSEC_DATALENSE_REQUIRE_SEALED"] = "1";
            return ContextHandoff.StartWithContext(psi, storageContext);
        }
    }
}
