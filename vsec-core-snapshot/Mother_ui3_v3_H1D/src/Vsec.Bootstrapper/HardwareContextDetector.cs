using Vsec.Runtime;
using Vsec.Runtime.Security;

namespace Vsec.Bootstrapper
{
    // H1E: thin wrapper around the canonical runtime-core hardware-context route.
    // Keeping this facade avoids churn in bootstrapper tests and call-sites.
    internal static class HardwareContextDetector
    {
        internal static byte[] Compute28Bytes(string uxRoot, string dataRoot, uint diskNumber)
        {
            Exception? last = null;

            for (int attempt = 1; attempt <= 180; attempt++)
            {
                try
                {
                    return Compute28BytesOnce(uxRoot);
                }
                catch (InvalidOperationException ex) when (ex.Message.Contains("SanitizedUsbId niet beschikbaar", StringComparison.OrdinalIgnoreCase))
                {
                    last = ex;
                    System.Threading.Thread.Sleep(500);
                }
            }

            throw last ?? new InvalidOperationException("FAIL_CLOSED: hardware-context niet beschikbaar");
        }

        private static byte[] Compute28BytesOnce(string uxRoot)
        {
            var source = new UsbContextSourceWmi(uxRoot);
            return UsbContext.BuildHardwareContext(source).Serialize28Bytes();
        }

        internal static byte[] Serialize28Bytes(
            string sanitizedUsbId,
            uint diskSignature,
            uint volSerialUx,
            uint volSerialData)
        {
            return new HardwareContext(
                sanitizedUsbId,
                diskSignature,
                volSerialUx,
                volSerialData).Serialize28Bytes();
        }
    }
}
