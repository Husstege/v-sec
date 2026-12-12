using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Vsec.ProductKey;

// WebAuthn through Windows' webauthn.dll, only what the product key needs: registering a key with the prf extension
// (the provisioner) and asking a registered key for one prf output (the starter and the provisioner).
//
// The structures mirror python-fido2 2.2.1 (fido2/client/win_api.py, which follows Microsoft's webauthn.h), the code
// path that worked on the user's Windows pc in E43. Field names are kept identical so that
// experiments/product_key/winapi_layout.py can compare every offset with that file.
//
// The prf extension is WebAuthn's form of CTAP2 hmac-secret: Windows hashes each salt as
// SHA-256("WebAuthn PRF" || 0x00 || salt) before it reaches the key (flag WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG
// is NOT set, as in python-fido2's prf path). The output is 32 bytes and never leaves this process except as the input
// of the key-encryption keys in VsecKeyFile.
public static class VsecWebAuthn
{
    // A name under .test (RFC 2606) is reserved: no website can claim it, so no web page can ask a key for this prf.
    // A program on the same pc can, with the user's PIN and touch; that is in the limits of the protocol.
    public const string RpId = "keys.vsec.test";
    public const string Origin = "https://" + RpId;

    public const byte FlagUserPresent = 0x01;
    public const byte FlagUserVerified = 0x04;

    /// <summary>
    /// A registration and the three signals for prf, recorded separately (first hardware attempt 20261211T085118Z-ae4c42ba):
    /// Windows' bPrfEnabled (attestation version 5 or later, else null), the "hmac-secret" output in the key's own
    /// authenticator data (null when the key sent no extensions), and the length of a prf result Windows returned at
    /// registration for the eval salt (null when none). None of them is decisive alone; the prf request after the
    /// registration is.
    /// </summary>
    public sealed record Registration(byte[] CredentialId, byte Flags, uint Counter, bool? WindowsPrfEnabled,
                                      bool? HmacSecretExtension, int? RegistrationPrfBytes, int StructVersion)
    {
        public bool AnyPrfSignal => WindowsPrfEnabled == true || HmacSecretExtension == true || RegistrationPrfBytes == 32;
    }
    public sealed record PrfResult(byte[] CredentialId, byte[] Output, byte Flags, uint Counter);

    public static int ApiVersion() => Native.WebAuthNGetApiVersionNumber();

    // Registration needs bEnablePrf (MakeCredentialOptions version 6, API version 6); the prf result needs
    // pHmacSecretSaltValues (GetAssertionOptions version 6) and pHmacSecret (Assertion version 3).
    public const int MinimumApiVersion = 6;

    public static Registration Register(string label, IReadOnlyList<byte[]> exclude, IntPtr window, uint timeoutMs = 120_000)
    {
        int api = RequireApi();
        var mem = new Arena();
        try
        {
            var rp = new WEBAUTHN_RP_ENTITY_INFORMATION
            {
                dwVersion = (uint)StructVersion(api, "WebAuthNRpEntityInformation"),
                pwszId = mem.Str(RpId),
                pwszName = mem.Str("V-SEC"),
            };
            byte[] userId = RandomNumberGenerator.GetBytes(16);
            var user = new WEBAUTHN_USER_ENTITY_INFORMATION
            {
                dwVersion = (uint)StructVersion(api, "WebAuthNUserEntityInformation"),
                cbId = (uint)userId.Length,
                pbId = mem.Bytes(userId),
                pwszName = mem.Str("vsec-key-" + label),
                pwszDisplayName = mem.Str("V-SEC key " + label),
            };
            var algs = new[] { -7, -8, -257 };   // ES256, EdDSA, RS256: the key picks; the starter does not verify the signature
            var cose = new WEBAUTHN_COSE_CREDENTIAL_PARAMETER[algs.Length];
            for (int i = 0; i < algs.Length; i++)
                cose[i] = new WEBAUTHN_COSE_CREDENTIAL_PARAMETER
                {
                    dwVersion = (uint)StructVersion(api, "WebAuthNCoseCredentialParameter"),
                    pwszCredentialType = mem.Str("public-key"),
                    lAlg = algs[i],
                };
            var coseParams = new WEBAUTHN_COSE_CREDENTIAL_PARAMETERS
            {
                cCredentialParameters = (uint)cose.Length,
                pCredentialParameters = mem.Array(cose),
            };
            var clientData = ClientData(mem, api, "webauthn.create");

            var hmacOn = mem.Struct(1);   // BOOL TRUE for the "hmac-secret" extension, as python-fido2 sends with prf
            int optionsVersion = StructVersion(api, "WebAuthNMakeCredentialOptions");
            // As in E43 (python-fido2 with an eval salt at registration, the route that worked on this pc): an eval
            // salt goes along, through pPRFGlobalEval (options version 8 or later). Its result is not used.
            var evalSalt = new WEBAUTHN_HMAC_SECRET_SALT { cbFirst = 32, pbFirst = mem.Bytes(RandomNumberGenerator.GetBytes(32)) };
            var ext = new WEBAUTHN_EXTENSION { pwszExtensionIdentifier = mem.Str("hmac-secret"), cbExtension = 4, pvExtension = hmacOn };
            var options = new WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS
            {
                dwVersion = (uint)optionsVersion,
                dwTimeoutMilliseconds = timeoutMs,
                Extensions = new WEBAUTHN_EXTENSIONS { cExtensions = 1, pExtensions = mem.Array(new[] { ext }) },
                dwAuthenticatorAttachment = 2,            // cross-platform: an external security key
                bRequireResidentKey = 0,
                dwUserVerificationRequirement = 1,        // required: PIN
                dwAttestationConveyancePreference = 1,    // none
                pExcludeCredentialList = mem.Struct(CredentialList(mem, api, exclude)),
                bEnablePrf = 1,
                pPRFGlobalEval = optionsVersion >= 8 ? mem.Struct(evalSalt) : IntPtr.Zero,
            };

            IntPtr result = IntPtr.Zero;
            int hr = Native.WebAuthNAuthenticatorMakeCredential(
                window, mem.Struct(rp), mem.Struct(user), mem.Struct(coseParams), mem.Struct(clientData), mem.Struct(options), out result);
            if (hr != 0 || result == IntPtr.Zero)
                throw new WebAuthnException("registration", hr);
            try
            {
                int version = Marshal.ReadInt32(result, Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("dwVersion"));
                byte[] credentialId = ReadBytes(result, Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("cbCredentialId"), Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("pbCredentialId"));
                byte[] authData = ReadBytes(result, Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("cbAuthenticatorData"), Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("pbAuthenticatorData"));
                bool? windowsPrf = version >= 5 ? Marshal.ReadInt32(result, Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("bPrfEnabled")) != 0 : null;
                int? registrationPrfBytes = null;
                if (version >= 7)
                {
                    IntPtr secret = Marshal.ReadIntPtr(result, Off<WEBAUTHN_CREDENTIAL_ATTESTATION>("pHmacSecret"));
                    if (secret != IntPtr.Zero)
                        registrationPrfBytes = Marshal.ReadInt32(secret, Off<WEBAUTHN_HMAC_SECRET_SALT>("cbFirst"));
                }
                (byte flags, uint counter) = FlagsAndCounter(authData);
                return new Registration(credentialId, flags, counter, windowsPrf, AuthDataHmacSecret(authData),
                                        registrationPrfBytes, version);
            }
            finally
            {
                Native.WebAuthNFreeCredentialAttestation(result);
            }
        }
        finally
        {
            mem.Dispose();
        }
    }

    // One prompt: Windows asks for any of the allowed keys; each has its own salt (evalByCredential). The answer says
    // which key it was, and carries that key's prf output.
    public static PrfResult Prf(IReadOnlyList<(byte[] CredentialId, byte[] Salt)> allowed, IntPtr window, uint timeoutMs = 120_000)
    {
        if (allowed.Count == 0)
            throw new ArgumentException("No registered key.", nameof(allowed));
        int api = RequireApi();
        var mem = new Arena();
        try
        {
            var clientData = ClientData(mem, api, "webauthn.get");
            var perCredential = new WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT[allowed.Count];
            for (int i = 0; i < allowed.Count; i++)
            {
                if (allowed[i].Salt.Length != 32)
                    throw new ArgumentException("A prf salt is 32 bytes.");
                var salt = new WEBAUTHN_HMAC_SECRET_SALT { cbFirst = 32, pbFirst = mem.Bytes(allowed[i].Salt) };
                perCredential[i] = new WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT
                {
                    cbCredID = (uint)allowed[i].CredentialId.Length,
                    pbCredID = mem.Bytes(allowed[i].CredentialId),
                    pHmacSecretSalt = mem.Struct(salt),
                };
            }
            var saltValues = new WEBAUTHN_HMAC_SECRET_SALT_VALUES
            {
                pGlobalHmacSalt = IntPtr.Zero,
                cCredWithHmacSecretSaltList = (uint)perCredential.Length,
                pCredWithHmacSecretSaltList = mem.Array(perCredential),
            };
            var ids = new List<byte[]>();
            foreach (var a in allowed) ids.Add(a.CredentialId);
            var options = new WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS
            {
                dwVersion = (uint)StructVersion(api, "WebAuthNGetAssertionOptions"),
                dwTimeoutMilliseconds = timeoutMs,
                dwAuthenticatorAttachment = 2,
                dwUserVerificationRequirement = 1,
                dwFlags = 0,                                  // prf, not raw hmac-secret: Windows hashes the salts
                pAllowCredentialList = mem.Struct(CredentialList(mem, api, ids)),
                pHmacSecretSaltValues = mem.Struct(saltValues),
            };

            IntPtr result = IntPtr.Zero;
            int hr = Native.WebAuthNAuthenticatorGetAssertion(window, RpId, mem.Struct(clientData), mem.Struct(options), out result);
            if (hr != 0 || result == IntPtr.Zero)
                throw new WebAuthnException("key request", hr);
            try
            {
                int version = Marshal.ReadInt32(result, Off<WEBAUTHN_ASSERTION>("dwVersion"));
                byte[] authData = ReadBytes(result, Off<WEBAUTHN_ASSERTION>("cbAuthenticatorData"), Off<WEBAUTHN_ASSERTION>("pbAuthenticatorData"));
                int credential = Off<WEBAUTHN_ASSERTION>("Credential");
                byte[] credentialId = ReadBytes(result, credential + Off<WEBAUTHN_CREDENTIAL>("cbId"), credential + Off<WEBAUTHN_CREDENTIAL>("pbId"));
                if (version < 3)
                    throw new WebAuthnException("this Windows version returns no prf result", 0);
                IntPtr secret = Marshal.ReadIntPtr(result, Off<WEBAUTHN_ASSERTION>("pHmacSecret"));
                if (secret == IntPtr.Zero)
                    throw new WebAuthnException("the key returned no prf result", 0);
                byte[] output = ReadBytes(secret, Off<WEBAUTHN_HMAC_SECRET_SALT>("cbFirst"), Off<WEBAUTHN_HMAC_SECRET_SALT>("pbFirst"));
                (byte flags, uint counter) = FlagsAndCounter(authData);
                return new PrfResult(credentialId, output, flags, counter);
            }
            finally
            {
                // webauthn.dll owns this memory; it frees the prf output with the assertion.
                Native.WebAuthNFreeAssertion(result);
            }
        }
        finally
        {
            mem.Dispose();
        }
    }

    public static IntPtr ForegroundWindow() => Native.GetForegroundWindow();

    private static int RequireApi()
    {
        int api = Native.WebAuthNGetApiVersionNumber();
        if (api < MinimumApiVersion)
            throw new WebAuthnException($"Windows WebAuthn API version {api}; prf needs version {MinimumApiVersion} or later", 0);
        return api;
    }

    private static WEBAUTHN_CLIENT_DATA ClientData(Arena mem, int api, string type)
    {
        string challenge = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        byte[] json = Encoding.UTF8.GetBytes(
            "{\"type\":\"" + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + Origin + "\",\"crossOrigin\":false}");
        return new WEBAUTHN_CLIENT_DATA
        {
            dwVersion = (uint)StructVersion(api, "WebAuthNClientData"),
            cbClientDataJSON = (uint)json.Length,
            pbClientDataJSON = mem.Bytes(json),
            pwszHashAlgId = mem.Str("SHA-256"),
        };
    }

    private static WEBAUTHN_CREDENTIAL_LIST CredentialList(Arena mem, int api, IReadOnlyList<byte[]> ids)
    {
        var pointers = new IntPtr[ids.Count];
        for (int i = 0; i < ids.Count; i++)
            pointers[i] = mem.Struct(new WEBAUTHN_CREDENTIAL_EX
            {
                dwVersion = (uint)StructVersion(api, "WebAuthNCredentialEx"),
                cbId = (uint)ids[i].Length,
                pbId = mem.Bytes(ids[i]),
                pwszCredentialType = mem.Str("public-key"),
                dwTransports = 0,
            });
        return new WEBAUTHN_CREDENTIAL_LIST { cCredentials = (uint)ids.Count, ppCredentials = ids.Count == 0 ? IntPtr.Zero : mem.Pointers(pointers) };
    }

    /// <summary>
    /// The "hmac-secret" output of a registration in the key's own authenticator data, as python-fido2 reads it:
    /// rpIdHash (32) | flags (1) | signCount (4) | [AAGUID (16) | length (2) | credential id | COSE key (CBOR)] if AT |
    /// [extensions (CBOR map)] if ED. Returns true or false when the map holds "hmac-secret", null otherwise.
    /// </summary>
    public static bool? AuthDataHmacSecret(byte[] authData)
    {
        if (authData.Length < 37 || (authData[32] & 0x80) == 0)
            return null;
        int pos = 37;
        if ((authData[32] & 0x40) != 0)
        {
            pos += 16;
            int idLength = authData[pos] << 8 | authData[pos + 1];
            pos += 2 + idLength;
            pos = Cbor.Skip(authData, pos);
        }
        return Cbor.MapBool(authData, pos, "hmac-secret");
    }

    // A minimal CBOR reader for authenticator data (definite lengths only).
    internal static class Cbor
    {
        private static (int Major, ulong Arg, int Pos) Head(byte[] b, int pos)
        {
            int major = b[pos] >> 5, info = b[pos] & 0x1f;
            pos++;
            if (info < 24) return (major, (ulong)info, pos);
            int n = info switch { 24 => 1, 25 => 2, 26 => 4, 27 => 8, _ => throw new FormatException("indefinite CBOR length") };
            ulong arg = 0;
            for (int i = 0; i < n; i++) arg = arg << 8 | b[pos + i];
            return (major, arg, pos + n);
        }

        public static int Skip(byte[] b, int pos)
        {
            var (major, arg, p) = Head(b, pos);
            switch (major)
            {
                case 2: case 3: return checked(p + (int)arg);
                case 4: for (ulong i = 0; i < arg; i++) p = Skip(b, p); return p;
                case 5: for (ulong i = 0; i < 2 * arg; i++) p = Skip(b, p); return p;
                case 6: return Skip(b, p);
                default: return p;                         // integers, simple values and floats
            }
        }

        public static bool? MapBool(byte[] b, int pos, string key)
        {
            var (major, count, p) = Head(b, pos);
            if (major != 5) return null;
            for (ulong i = 0; i < count; i++)
            {
                var (km, klen, kp) = Head(b, p);
                string? name = km == 3 ? Encoding.UTF8.GetString(b, kp, (int)klen) : null;
                p = Skip(b, p);
                if (name == key && (b[p] == 0xf5 || b[p] == 0xf4))
                    return b[p] == 0xf5;
                p = Skip(b, p);
            }
            return null;
        }
    }

    // authenticatorData: rpIdHash (32) | flags (1) | signCount (4, big-endian) | ...
    private static (byte Flags, uint Counter) FlagsAndCounter(byte[] authData)
    {
        if (authData.Length < 37)
            throw new WebAuthnException("authenticator data too short", 0);
        byte[] expected = SHA256.HashData(Encoding.UTF8.GetBytes(RpId));
        if (!CryptographicOperations.FixedTimeEquals(expected, authData.AsSpan(0, 32)))
            throw new WebAuthnException("authenticator data for another relying party", 0);
        return (authData[32], (uint)(authData[33] << 24 | authData[34] << 16 | authData[35] << 8 | authData[36]));
    }

    private static byte[] ReadBytes(IntPtr baseAddress, int countOffset, int pointerOffset)
    {
        int count = Marshal.ReadInt32(baseAddress, countOffset);
        IntPtr data = Marshal.ReadIntPtr(baseAddress, pointerOffset);
        if (count < 0 || count > 1 << 20 || (count > 0 && data == IntPtr.Zero))
            throw new WebAuthnException("malformed result from webauthn.dll", 0);
        var bytes = new byte[count];
        if (count > 0) Marshal.Copy(data, bytes, 0, count);
        return bytes;
    }

    private static int Off<T>(string field) => (int)Marshal.OffsetOf<T>(field);

    // python-fido2's WEBAUTHN_STRUCT_VERSIONS: the struct version that goes with each API version.
    private static readonly (int Api, string Name, int Version)[] VersionTable =
    {
        (1, "WebAuthNRpEntityInformation", 1), (1, "WebAuthNUserEntityInformation", 1), (1, "WebAuthNClientData", 1),
        (1, "WebAuthNCoseCredentialParameter", 1), (1, "WebAuthNCredential", 1), (1, "WebAuthNCredentialEx", 1),
        (1, "WebAuthNMakeCredentialOptions", 3), (1, "WebAuthNGetAssertionOptions", 4), (1, "WebAuthNCredentialAttestation", 3),
        (1, "WebAuthNAssertion", 1),
        (3, "WebAuthNMakeCredentialOptions", 4), (3, "WebAuthNGetAssertionOptions", 5), (3, "WebAuthNCredentialAttestation", 4),
        (3, "WebAuthNAssertion", 2),
        (4, "WebAuthNMakeCredentialOptions", 5), (4, "WebAuthNGetAssertionOptions", 6), (4, "WebAuthNAssertion", 3),
        (6, "WebAuthNMakeCredentialOptions", 6), (6, "WebAuthNCredentialAttestation", 5), (6, "WebAuthNAssertion", 4),
        (7, "WebAuthNMakeCredentialOptions", 7), (7, "WebAuthNGetAssertionOptions", 7), (7, "WebAuthNCredentialAttestation", 6),
        (7, "WebAuthNAssertion", 5),
        (8, "WebAuthNMakeCredentialOptions", 8), (8, "WebAuthNCredentialAttestation", 7), (8, "WebAuthNGetAssertionOptions", 8),
        (9, "WebAuthNMakeCredentialOptions", 9), (9, "WebAuthNGetAssertionOptions", 9), (9, "WebAuthNAssertion", 6),
        (9, "WebAuthNCredentialAttestation", 8),
    };

    public static int StructVersion(int api, string name)
    {
        for (int v = api; v > 0; v--)
            foreach (var row in VersionTable)
                if (row.Api == v && row.Name == name)
                    return row.Version;
        throw new ArgumentException("Unknown structure " + name);
    }

    // Unmanaged memory for one call; everything is freed afterwards. Salts and credential IDs are zeroed first.
    private sealed class Arena : IDisposable
    {
        private readonly List<(IntPtr Ptr, int Size)> _blocks = new();

        private IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(Math.Max(size, 1));
            _blocks.Add((p, size));
            return p;
        }

        public IntPtr Bytes(byte[] data)
        {
            IntPtr p = Alloc(data.Length);
            Marshal.Copy(data, 0, p, data.Length);
            return p;
        }

        public IntPtr Str(string s) => Bytes(Encoding.Unicode.GetBytes(s + "\0"));

        public IntPtr Struct<T>(T value) where T : struct
        {
            IntPtr p = Alloc(Marshal.SizeOf<T>());
            Marshal.StructureToPtr(value, p, false);
            return p;
        }

        public IntPtr Array<T>(T[] values) where T : struct
        {
            int size = Marshal.SizeOf<T>();
            IntPtr p = Alloc(size * values.Length);
            for (int i = 0; i < values.Length; i++)
                Marshal.StructureToPtr(values[i], p + i * size, false);
            return p;
        }

        public IntPtr Pointers(IntPtr[] values)
        {
            IntPtr p = Alloc(IntPtr.Size * values.Length);
            Marshal.Copy(values, 0, p, values.Length);
            return p;
        }

        public void Dispose()
        {
            foreach (var (ptr, size) in _blocks)
            {
                for (int i = 0; i < size; i++) Marshal.WriteByte(ptr, i, 0);
                Marshal.FreeHGlobal(ptr);
            }
            _blocks.Clear();
        }
    }

    private static class Native
    {
        [DllImport("webauthn.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int WebAuthNGetApiVersionNumber();

        [DllImport("webauthn.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int WebAuthNAuthenticatorMakeCredential(
            IntPtr hWnd, IntPtr pRpInformation, IntPtr pUserInformation, IntPtr pPubKeyCredParams,
            IntPtr pWebAuthNClientData, IntPtr pWebAuthNMakeCredentialOptions, out IntPtr ppWebAuthNCredentialAttestation);

        [DllImport("webauthn.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int WebAuthNAuthenticatorGetAssertion(
            IntPtr hWnd, string pwszRpId, IntPtr pWebAuthNClientData, IntPtr pWebAuthNGetAssertionOptions,
            out IntPtr ppWebAuthNAssertion);

        [DllImport("webauthn.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern void WebAuthNFreeCredentialAttestation(IntPtr pWebAuthNCredentialAttestation);

        [DllImport("webauthn.dll", ExactSpelling = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern void WebAuthNFreeAssertion(IntPtr pWebAuthNAssertion);

        [DllImport("webauthn.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern IntPtr WebAuthNGetErrorName(int hr);

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();
    }

    public sealed class WebAuthnException : Exception
    {
        public int HResult32 { get; }

        public WebAuthnException(string what, int hr) : base(Describe(what, hr)) => HResult32 = hr;

        private static string Describe(string what, int hr)
        {
            if (hr == 0) return what;
            string name = "";
            try { name = Marshal.PtrToStringUni(Native.WebAuthNGetErrorName(hr)) ?? ""; } catch { }
            return $"{what} failed: 0x{hr:X8} {name}".TrimEnd();
        }
    }

    // --- Structures (names as in python-fido2's win_api.py; all fields up to the newest version it knows) ---
#pragma warning disable CS0649, IDE1006
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_COSE_CREDENTIAL_PARAMETER { public uint dwVersion; public IntPtr pwszCredentialType; public int lAlg; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { public uint cCredentialParameters; public IntPtr pCredentialParameters; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CLIENT_DATA { public uint dwVersion; public uint cbClientDataJSON; public IntPtr pbClientDataJSON; public IntPtr pwszHashAlgId; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_RP_ENTITY_INFORMATION { public uint dwVersion; public IntPtr pwszId; public IntPtr pwszName; public IntPtr pwszIcon; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_USER_ENTITY_INFORMATION { public uint dwVersion; public uint cbId; public IntPtr pbId; public IntPtr pwszName; public IntPtr pwszIcon; public IntPtr pwszDisplayName; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CREDENTIAL_EX { public uint dwVersion; public uint cbId; public IntPtr pbId; public IntPtr pwszCredentialType; public uint dwTransports; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CREDENTIAL_LIST { public uint cCredentials; public IntPtr ppCredentials; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_HMAC_SECRET_SALT { public uint cbFirst; public IntPtr pbFirst; public uint cbSecond; public IntPtr pbSecond; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT { public uint cbCredID; public IntPtr pbCredID; public IntPtr pHmacSecretSalt; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_HMAC_SECRET_SALT_VALUES { public IntPtr pGlobalHmacSalt; public uint cCredWithHmacSecretSaltList; public IntPtr pCredWithHmacSecretSaltList; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_EXTENSION { public IntPtr pwszExtensionIdentifier; public uint cbExtension; public IntPtr pvExtension; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_EXTENSIONS { public uint cExtensions; public IntPtr pExtensions; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CREDENTIAL { public uint dwVersion; public uint cbId; public IntPtr pbId; public IntPtr pwszCredentialType; }
    [StructLayout(LayoutKind.Sequential)] internal struct WEBAUTHN_CREDENTIALS { public uint cCredentials; public IntPtr pCredentials; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS
    {
        public uint dwVersion; public uint dwTimeoutMilliseconds; public WEBAUTHN_CREDENTIALS CredentialList; public WEBAUTHN_EXTENSIONS Extensions;
        public uint dwAuthenticatorAttachment; public uint dwUserVerificationRequirement; public uint dwFlags;
        public IntPtr pwszU2fAppId; public IntPtr pbU2fAppId;                                   // 2
        public IntPtr pCancellationId;                                                          // 3
        public IntPtr pAllowCredentialList;                                                     // 4
        public uint dwCredLargeBlobOperation; public uint cbCredLargeBlob; public IntPtr pbCredLargeBlob; // 5
        public IntPtr pHmacSecretSaltValues; public int bBrowserInPrivateMode;                 // 6
        public IntPtr pLinkedDevice; public int bAutoFill; public uint cbJsonExt; public IntPtr pbJsonExt; // 7
        public uint cCredentialHints; public IntPtr ppwszCredentialHints;                       // 8
        public IntPtr pwszRemoteWebOrigin; public uint cbPublicKeyCredentialRequestOptionsJSON; // 9
        public IntPtr pbPublicKeyCredentialRequestOptionsJSON; public uint cbAuthenticatorId; public IntPtr pbAuthenticatorId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WEBAUTHN_ASSERTION
    {
        public uint dwVersion; public uint cbAuthenticatorData; public IntPtr pbAuthenticatorData; public uint cbSignature; public IntPtr pbSignature;
        public WEBAUTHN_CREDENTIAL Credential; public uint cbUserId; public IntPtr pbUserId;
        public WEBAUTHN_EXTENSIONS Extensions; public uint cbCredLargeBlob; public IntPtr pbCredLargeBlob; public uint dwCredLargeBlobStatus; // 2
        public IntPtr pHmacSecret;                                                              // 3
        public uint dwUsedTransports;                                                           // 4
        public uint cbUnsignedExtensionOutputs; public IntPtr pbUnsignedExtensionOutputs;       // 5
        public uint cbClientDataJSON; public IntPtr pbClientDataJSON; public uint cbAuthenticationResponseJSON; public IntPtr pbAuthenticationResponseJSON; // 6
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS
    {
        public uint dwVersion; public uint dwTimeoutMilliseconds; public WEBAUTHN_CREDENTIALS CredentialList; public WEBAUTHN_EXTENSIONS Extensions;
        public uint dwAuthenticatorAttachment; public int bRequireResidentKey; public uint dwUserVerificationRequirement;
        public uint dwAttestationConveyancePreference; public uint dwFlags;
        public IntPtr pCancellationId;                                                          // 2
        public IntPtr pExcludeCredentialList;                                                   // 3
        public uint dwEnterpriseAttestation; public uint dwLargeBlobSupport; public int bPreferResidentKey; // 4
        public int bBrowserInPrivateMode;                                                       // 5
        public int bEnablePrf;                                                                  // 6
        public IntPtr pLinkedDevice; public uint cbJsonExt; public IntPtr pbJsonExt;            // 7
        public IntPtr pPRFGlobalEval; public uint cCredentialHints; public IntPtr ppwszCredentialHints; public int bThirdPartyPayment; // 8
        public IntPtr pwszRemoteWebOrigin; public uint cbPublicKeyCredentialCreationOptionsJSON; public IntPtr pbPublicKeyCredentialCreationOptionsJSON; // 9
        public uint cbAuthenticatorId; public IntPtr pbAuthenticatorId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WEBAUTHN_CREDENTIAL_ATTESTATION
    {
        public uint dwVersion; public IntPtr pwszFormatType; public uint cbAuthenticatorData; public IntPtr pbAuthenticatorData;
        public uint cbAttestation; public IntPtr pbAttestation; public uint dwAttestationDecodeType; public IntPtr pvAttestationDecode;
        public uint cbAttestationObject; public IntPtr pbAttestationObject; public uint cbCredentialId; public IntPtr pbCredentialId;
        public WEBAUTHN_EXTENSIONS Extensions;                                                  // 2
        public uint dwUsedTransport;                                                            // 3
        public int bEpAtt; public int bLargeBlobSupported; public int bResidentKey;             // 4
        public int bPrfEnabled;                                                                 // 5
        public uint cbUnsignedExtensionOutputs; public IntPtr pbUnsignedExtensionOutputs;       // 6
        public IntPtr pHmacSecret; public int bThirdPartyPayment;                               // 7
        public uint dwTransports; public uint cbClientDataJSON; public IntPtr pbClientDataJSON; // 8
        public uint cbRegistrationResponseJSON; public IntPtr pbRegistrationResponseJSON;
    }
#pragma warning restore CS0649, IDE1006

    // For the layout check (experiments/product_key/winapi_layout.py): every structure with python-fido2's class name.
    public static IEnumerable<(string Python, Type Type)> LayoutTypes() => new (string, Type)[]
    {
        ("WebAuthNCoseCredentialParameter", typeof(WEBAUTHN_COSE_CREDENTIAL_PARAMETER)),
        ("WebAuthNCoseCredentialParameters", typeof(WEBAUTHN_COSE_CREDENTIAL_PARAMETERS)),
        ("WebAuthNClientData", typeof(WEBAUTHN_CLIENT_DATA)),
        ("WebAuthNRpEntityInformation", typeof(WEBAUTHN_RP_ENTITY_INFORMATION)),
        ("WebAuthNUserEntityInformation", typeof(WEBAUTHN_USER_ENTITY_INFORMATION)),
        ("WebAuthNCredentialEx", typeof(WEBAUTHN_CREDENTIAL_EX)),
        ("WebAuthNCredentialList", typeof(WEBAUTHN_CREDENTIAL_LIST)),
        ("WebAuthNHmacSecretSalt", typeof(WEBAUTHN_HMAC_SECRET_SALT)),
        ("WebAuthNCredWithHmacSecretSalt", typeof(WEBAUTHN_CRED_WITH_HMAC_SECRET_SALT)),
        ("WebAuthNHmacSecretSaltValues", typeof(WEBAUTHN_HMAC_SECRET_SALT_VALUES)),
        ("WebAuthNExtension", typeof(WEBAUTHN_EXTENSION)),
        ("WebAuthNExtensions", typeof(WEBAUTHN_EXTENSIONS)),
        ("WebAuthNCredential", typeof(WEBAUTHN_CREDENTIAL)),
        ("WebAuthNCredentials", typeof(WEBAUTHN_CREDENTIALS)),
        ("WebAuthNGetAssertionOptions", typeof(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS)),
        ("WebAuthNAssertion", typeof(WEBAUTHN_ASSERTION)),
        ("WebAuthNMakeCredentialOptions", typeof(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS)),
        ("WebAuthNCredentialAttestation", typeof(WEBAUTHN_CREDENTIAL_ATTESTATION)),
    };
}
