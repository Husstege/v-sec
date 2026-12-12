using System.Security.Cryptography;
using Vsec.ProductKey;

// A software stand-in for a FIDO2 key with hmac-secret, as experiments/datalense_context/software.py: two random
// secrets (with and without user verification); prf(salt) = HMAC-SHA256(secret, SHA-256("WebAuthn PRF" || 0 || salt)).
sealed class SoftKey
{
    public byte[] Id { get; }
    public byte[] Uv { get; }
    public byte[] NoUv { get; }
    public SoftKey() : this(RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32), RandomNumberGenerator.GetBytes(32)) { }
    public SoftKey(byte[] id, byte[] uv, byte[] noUv) { Id = id; Uv = uv; NoUv = noUv; }
    public byte[] Prf(byte[] salt, bool uv) =>
        HMACSHA256.HashData(uv ? Uv : NoUv, SHA256.HashData([.. "WebAuthn PRF"u8, 0, .. salt]));
}

// One request, answered by the key that is "plugged in"; like Windows, it only answers if its credential is allowed.
sealed class SoftPrfSource(SoftKey key, bool uv) : IPrfSource
{
    public VsecWebAuthn.PrfResult Evaluate(IReadOnlyList<(byte[] CredentialId, byte[] Salt)> allowed)
    {
        foreach (var (id, salt) in allowed)
            if (id.AsSpan().SequenceEqual(key.Id))
                return new VsecWebAuthn.PrfResult(key.Id, key.Prf(salt, uv), (byte)(uv ? 0x05 : 0x01), 1);
        // A key with no allowed credential: Windows reports an error; here the key answers with its own id, which the
        // opener must refuse as not registered.
        return new VsecWebAuthn.PrfResult(key.Id, key.Prf(allowed[0].Salt, uv), (byte)(uv ? 0x05 : 0x01), 1);
    }
}

// Keys plugged in one after another; registering a key that is in the exclude list fails, as on a real key.
sealed class SoftRegistrar(List<SoftKey> keys) : IKeyRegistrar
{
    private int _next = -1;
    public int Calls { get; private set; }
    public VsecWebAuthn.Registration Register(string label, IReadOnlyList<byte[]> exclude)
    {
        Calls++;
        var key = keys[++_next];
        if (exclude.Any(e => e.AsSpan().SequenceEqual(key.Id)))
            throw new InvalidOperationException("credential excluded");
        return new VsecWebAuthn.Registration(key.Id, 0xC5, 0, true, true, null, 8);
    }
    public VsecWebAuthn.PrfResult Prf(byte[] credentialId, byte[] salt)
    {
        Calls++;
        var key = keys[_next];
        return new VsecWebAuthn.PrfResult(key.Id, key.Prf(salt, true), 0x05, 1);
    }
}
