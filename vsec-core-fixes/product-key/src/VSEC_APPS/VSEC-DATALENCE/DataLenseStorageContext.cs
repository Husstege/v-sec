using System;
using System.Security.Cryptography;

namespace Vsec.Apps.DataLense;

/// <summary>
/// Product-key patch (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, design 5): the storage context C_st, held only in memory.
/// The SandboxHost sets it once at start from the starter's handoff, before anything touches DataLenseLabPacks (whose
/// static fields already read the pack catalog). Nothing else can set it: no environment variable, no file, no
/// fingerprint of the stick and no fixed lab value.
/// </summary>
public static class DataLenseStorageContext
{
    private static byte[]? _context;
    private static readonly object Gate = new();

    public static bool IsSet
    {
        get { lock (Gate) return _context is not null; }
    }

    public static void Set(byte[] context28)
    {
        if (context28.Length != 28)
            throw new ArgumentException("The storage context is 28 bytes.", nameof(context28));
        lock (Gate)
        {
            if (_context is not null)
                throw new InvalidOperationException("The storage context is set once per process.");
            _context = (byte[])context28.Clone();
        }
    }

    /// <summary>The context as the hex string the existing DataLense code expects.</summary>
    internal static string Hex()
    {
        lock (Gate)
        {
            if (_context is null)
                throw new InvalidOperationException(
                    "No storage context: DataLense must be started by Start.exe after a registered key answered.");
            return Convert.ToHexString(_context);
        }
    }

    public static void Clear()
    {
        lock (Gate)
        {
            if (_context is not null) CryptographicOperations.ZeroMemory(_context);
            _context = null;
        }
    }
}
