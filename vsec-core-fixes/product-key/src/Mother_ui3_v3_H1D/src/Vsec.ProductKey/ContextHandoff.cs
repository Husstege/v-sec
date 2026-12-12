using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Vsec.ProductKey;

/// <summary>
/// Hands the storage context from the starter to the one process that opens the storage (docs/PRODUCT_KEY_PATCH_PROTOCOL.md).
/// The starter starts that process itself with a redirected standard input and writes the context into that pipe, then
/// closes it. Only that child can read it: nothing goes on the command line, in an environment variable or in a file.
/// Format: the 8 ASCII bytes "VSECCTX1", then the 28-byte context. The child accepts exactly that and nothing else;
/// without a valid handoff it must stop.
/// </summary>
public static class ContextHandoff
{
    private static readonly byte[] Magic = "VSECCTX1"u8.ToArray();
    public const int ContextBytes = 28;

    /// <summary>Starts `startInfo` as a child and gives it `context` on its standard input. Returns the child.</summary>
    public static Process StartWithContext(ProcessStartInfo startInfo, byte[] context)
    {
        if (context.Length != ContextBytes)
            throw new ArgumentException("context must be 28 bytes", nameof(context));
        startInfo.UseShellExecute = false;
        startInfo.RedirectStandardInput = true;
        Process child = Process.Start(startInfo) ?? throw new InvalidOperationException("child process did not start");
        using (Stream input = child.StandardInput.BaseStream)
        {
            input.Write(Magic);
            input.Write(context);
            input.Flush();
        }
        return child;
    }

    /// <summary>
    /// True when standard input is a pipe, as the starter creates it. On Windows a console, a file redirected with
    /// "&lt; file" or no handle at all is not a pipe, so a context in a file is refused before it is read.
    /// </summary>
    public static bool StandardInputIsPipe()
    {
        if (!OperatingSystem.IsWindows())
            return Console.IsInputRedirected;
        IntPtr handle = GetStdHandle(-10);                // STD_INPUT_HANDLE
        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
            return false;
        return GetFileType(handle) == 3;                   // FILE_TYPE_PIPE
    }

    /// <summary>Reads the context from this process's standard input, or returns null (the caller must then stop).</summary>
    public static byte[]? Receive(TimeSpan timeout)
    {
        try
        {
            return ReceiveCore(timeout);
        }
        catch (Exception)
        {
            return null;                                   // any failure to read is no handoff
        }
    }

    private static byte[]? ReceiveCore(TimeSpan timeout)
    {
        if (!StandardInputIsPipe())
            return null;                                   // a console, a file or nothing: no handoff
        byte[] buffer = new byte[Magic.Length + ContextBytes + 1];
        int read = 0;
        using Stream input = Console.OpenStandardInput();
        var task = Task.Run(() =>
        {
            while (read < buffer.Length)
            {
                int n = input.Read(buffer, read, buffer.Length - read);
                if (n == 0) break;
                read += n;
            }
        });
        if (!task.Wait(timeout))
            return null;
        try
        {
            if (read != Magic.Length + ContextBytes || !buffer.AsSpan(0, Magic.Length).SequenceEqual(Magic))
                return null;                               // too short, too long, or not our format
            return buffer.AsSpan(Magic.Length, ContextBytes).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(IntPtr hFile);
}
