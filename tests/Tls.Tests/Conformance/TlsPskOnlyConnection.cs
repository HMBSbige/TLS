using System.Net.Security;
using System.Security.Cryptography;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>Drives a TLS 1.3 PSK-only handshake.</summary>
internal sealed class TlsPskOnlyConnection : PskOnlySecrets, IDisposable
{
	/// <param name="clientOffers12">Whether the client offers TLS 1.2 too, with TLS_PSK_WITH_AES_128_GCM_SHA256; the server still selects 1.3.</param>
	public TlsPskOnlyConnection(bool clientOffers12 = false)
		: base("tls13 ")
	{
		DtlsClientOptions client = new()
		{
			EnabledProtocols = clientOffers12 ? DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13 : DtlsProtocols.Dtls13,
			PskIdentity = "psk-only"u8.ToArray(),
			PskKey = Psk,
			UsePskWithoutForwardSecrecy = true,
			CipherSuites = clientOffers12 ? [TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256] : [TlsCipherSuite.TLS_AES_128_GCM_SHA256]
		};
		DtlsServerOptions server = new()
		{
			EnabledProtocols = DtlsProtocols.Dtls13,
			PskKeyResolver = static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(Psk),
			AllowPskWithoutForwardSecrecy = true,
			CipherSuites = [TlsCipherSuite.TLS_AES_128_GCM_SHA256]
		};
		Peers = new ProtocolPeers(TestProtocol.Tls13, client, server);
		ClientMessages = HandshakeEdits.RecordMessages(Peers.Client);
		ServerMessages = HandshakeEdits.RecordMessages(Peers.Server);
	}

	public ProtocolPeers Peers { get; }

	public override List<(HandshakeType Type, byte[] Body)> ClientMessages { get; }

	public override List<(HandshakeType Type, byte[] Body)> ServerMessages { get; }

	/// <summary>Known once the server sent its ServerHello.</summary>
	public TlsTrafficKeys ClientHandshakeKeys => new(ClientHandshakeSecret);

	public TlsTrafficKeys ServerHandshakeKeys => new(ServerHandshakeSecret);

	/// <summary>Known once the server sent its Finished.</summary>
	public TlsTrafficKeys ClientApplicationKeys => new(ClientApplicationSecret);

	public TlsTrafficKeys ServerApplicationKeys => new(ServerApplicationSecret);

	/// <summary>HKDF-Expand-Label with the "tls13 " prefix of RFC 9846, Section 7.1.</summary>
	public static byte[] ExpandLabel(byte[] secret, string label, ReadOnlySpan<byte> context, int length)
	{
		return ExpandLabel("tls13 ", secret, label, context, length);
	}

	public void Dispose()
	{
		Peers.Dispose();
	}
}

/// <summary>The AES-128-GCM keys of one TLS 1.3 traffic secret, applied as RFC 9846, Sections 5.2 and 5.3 define them.</summary>
internal sealed class TlsTrafficKeys(byte[] secret)
{
	private readonly byte[] _key = TlsPskOnlyConnection.ExpandLabel(secret, "key", [], 16);
	private readonly byte[] _iv = TlsPskOnlyConnection.ExpandLabel(secret, "iv", [], 12);

	/// <summary>The keys of the next traffic secret, after a KeyUpdate (RFC 9846, Section 7.2).</summary>
	public TlsTrafficKeys Next()
	{
		return new TlsTrafficKeys(TlsPskOnlyConnection.ExpandLabel(secret, "traffic upd", [], 32));
	}

	/// <summary>Protects one record, a TLSCiphertext whose header is the additional data (RFC 9846, Section 5.2).</summary>
	public byte[] Seal(ContentType type, ReadOnlySpan<byte> content, ulong sequence)
	{
		byte[] inner = [.. content, (byte)type];
		int length = inner.Length + 16;
		byte[] header = [(byte)ContentType.ApplicationData, 3, 3, (byte)(length >> 8), (byte)length];
		byte[] ciphertext = new byte[length];
		using (AesGcm aes = new(_key, 16))
		{
			aes.Encrypt(PskOnlySecrets.Nonce(_iv, sequence), inner, ciphertext.AsSpan(0, inner.Length), ciphertext.AsSpan(inner.Length), header);
		}

		return [.. header, .. ciphertext];
	}

	/// <summary>Deprotects a record as the <paramref name="sequence" />th under these keys; null when it does not open.</summary>
	public (ContentType Type, byte[] Content)? TryOpen(TlsRecord record, ulong sequence)
	{
		if (record.Type is not ContentType.ApplicationData || record.Payload.Length < 17)
		{
			return null;
		}

		byte[] header = [(byte)record.Type, (byte)(record.Version >> 8), (byte)record.Version, (byte)(record.Payload.Length >> 8), (byte)record.Payload.Length];
		byte[] inner = new byte[record.Payload.Length - 16];
		try
		{
			using AesGcm aes = new(_key, 16);
			aes.Decrypt(PskOnlySecrets.Nonce(_iv, sequence), record.Payload.AsSpan(0, inner.Length), record.Payload.AsSpan(inner.Length), inner, header);
		}
		catch (AuthenticationTagMismatchException)
		{
			return null;
		}

		return PskOnlySecrets.SplitInnerPlaintext(inner);
	}
}
