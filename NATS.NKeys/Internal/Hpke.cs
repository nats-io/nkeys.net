using System;
using System.Text;

namespace NATS.NKeys.Internal;

// HPKE (RFC 9180) base mode for one suite: X-Wing, HKDF-SHA256, AES-256-GCM.
// The KEM step is done by the caller; a context seals or opens one message (sequence number 0) and exports secrets.
internal sealed class Hpke : IDisposable
{
    public const int TagSize = 16;

    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int HashSize = 32;

    private static readonly byte[] Version = Encoding.ASCII.GetBytes("HPKE-v1");

    // "HPKE" || kem_id 0x647a || kdf_id 0x0001 || aead_id 0x0002
    private static readonly byte[] SuiteId = { 0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02 };

    private static readonly byte[] LabelPskIdHash = Encoding.ASCII.GetBytes("psk_id_hash");
    private static readonly byte[] LabelInfoHash = Encoding.ASCII.GetBytes("info_hash");
    private static readonly byte[] LabelSecret = Encoding.ASCII.GetBytes("secret");
    private static readonly byte[] LabelKey = Encoding.ASCII.GetBytes("key");
    private static readonly byte[] LabelBaseNonce = Encoding.ASCII.GetBytes("base_nonce");
    private static readonly byte[] LabelExp = Encoding.ASCII.GetBytes("exp");
    private static readonly byte[] LabelSec = Encoding.ASCII.GetBytes("sec");

    private readonly byte[] _key = new byte[KeySize];
    private readonly byte[] _baseNonce = new byte[NonceSize];
    private readonly byte[] _exporterSecret = new byte[HashSize];
    private readonly IAesGcmProvider _aes;
    private bool _used;

    public Hpke(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> info, IAesGcmProvider aes)
    {
        _aes = aes;

        // key_schedule_context = mode_base || psk_id_hash || info_hash
        Span<byte> context = stackalloc byte[1 + (2 * HashSize)];
        context[0] = 0;
        LabeledExtract(default, LabelPskIdHash, default, context.Slice(1, HashSize));
        LabeledExtract(default, LabelInfoHash, info, context.Slice(1 + HashSize));

        Span<byte> secret = stackalloc byte[HashSize];
        try
        {
            LabeledExtract(sharedSecret, LabelSecret, default, secret);
            LabeledExpand(secret, LabelKey, context, _key);
            LabeledExpand(secret, LabelBaseNonce, context, _baseNonce);
            LabeledExpand(secret, LabelExp, context, _exporterSecret);
        }
        catch
        {
            // No caller gets this object, so nothing else would clear what was derived so far.
            Dispose();
            throw;
        }
        finally
        {
            Kdf.Zero(secret);
        }
    }

    public void Export(ReadOnlySpan<byte> exporterContext, Span<byte> output) =>
        LabeledExpand(_exporterSecret, LabelSec, exporterContext, output);

    // Writes ciphertext || tag, plaintext.Length + TagSize bytes.
    public void Seal(ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output)
    {
        UseOnce();
        _aes.Encrypt(_key, _baseNonce, plaintext, output.Slice(0, plaintext.Length), output.Slice(plaintext.Length, TagSize), aad);
    }

    // Reads ciphertext || tag and writes input.Length - TagSize bytes. Returns false if authentication fails.
    public bool TryOpen(ReadOnlySpan<byte> aad, ReadOnlySpan<byte> input, Span<byte> plaintext)
    {
        UseOnce();
        var length = input.Length - TagSize;
        return _aes.Decrypt(_key, _baseNonce, input.Slice(0, length), input.Slice(length), plaintext.Slice(0, length), aad);
    }

    public void Dispose()
    {
        Kdf.Zero(_key);
        Kdf.Zero(_baseNonce);
        Kdf.Zero(_exporterSecret);
    }

    private static void LabeledExtract(ReadOnlySpan<byte> salt, ReadOnlySpan<byte> label, ReadOnlySpan<byte> ikm, Span<byte> prk)
    {
        var labeled = new byte[Version.Length + SuiteId.Length + label.Length + ikm.Length];
        var span = labeled.AsSpan();
        Version.CopyTo(span);
        SuiteId.CopyTo(span.Slice(Version.Length));
        label.CopyTo(span.Slice(Version.Length + SuiteId.Length));
        ikm.CopyTo(span.Slice(Version.Length + SuiteId.Length + label.Length));
        try
        {
            Kdf.Extract(labeled, salt, prk);
        }
        finally
        {
            // The copy holds the shared secret when that is the input.
            Kdf.Zero(labeled);
        }
    }

    private static void LabeledExpand(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> label, ReadOnlySpan<byte> info, Span<byte> output)
    {
        var labeled = new byte[2 + Version.Length + SuiteId.Length + label.Length + info.Length];
        var span = labeled.AsSpan();
        span[0] = (byte)(output.Length >> 8);
        span[1] = (byte)output.Length;
        Version.CopyTo(span.Slice(2));
        SuiteId.CopyTo(span.Slice(2 + Version.Length));
        label.CopyTo(span.Slice(2 + Version.Length + SuiteId.Length));
        info.CopyTo(span.Slice(2 + Version.Length + SuiteId.Length + label.Length));
        Kdf.Expand(prk, labeled, output);
    }

    // There is no sequence number: a second message under this context would reuse the key and nonce.
    private void UseOnce()
    {
        if (_used)
            throw new InvalidOperationException("HPKE context already used");

        _used = true;
    }
}
