using System.Runtime.InteropServices;

namespace Vsec.Bootstrapper
{
    // Minimale MessageBox via Win32 — bootstrapper heeft geen WPF.
    // Oplost scenario 1 UX-gap: zichtbare foutmelding zonder WPF.
    internal static class MessageBoxHelper
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(
            nint hWnd,
            string lpText,
            string lpCaption,
            uint uType);

        private const uint MB_OK          = 0x00000000;
        private const uint MB_ICONWARNING = 0x00000030;
        private const uint MB_ICONERROR   = 0x00000010;

        internal static void Show(string title, string message, bool isError = true)
        {
            uint flags = MB_OK | (isError ? MB_ICONERROR : MB_ICONWARNING);
            MessageBoxW(nint.Zero, message, title, flags);
        }
    }
}
