using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>Drives a TLS 1.3 PSK-only handshake.</summary>
internal sealed class TlsPskOnlyConnection : PskOnlySecrets, IDisposable
{
	internal const string LabelPrefix = "tls13 ";

	/// <param name="clientOffers12">Whether the client offers TLS 1.2 too, with TLS_PSK_WITH_AES_128_GCM_SHA256; the server still selects 1.3.</param>
	public TlsPskOnlyConnection(bool clientOffers12 = false)
		: base(LabelPrefix)
	{
		Peers = new ProtocolPeers(TestProtocol.Tls13, ClientOptions(clientOffers12), ServerOptions());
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

	public void Dispose()
	{
		Peers.Dispose();
	}
}

/// <summary>The AES-128-GCM keys of one TLS 1.3 traffic secret, applied as RFC 9846, Sections 5.2 and 5.3 define them.</summary>
internal sealed class TlsTrafficKeys(byte[] secret) : PskTrafficKeys(TlsPskOnlyConnection.LabelPrefix, secret)
{
	/// <summary>The keys of the next traffic secret, after a KeyUpdate (RFC 9846, Section 7.2).</summary>
	public TlsTrafficKeys Next()
	{
		return new TlsTrafficKeys(NextSecret());
	}

	/// <summary>Protects one record, a TLSCiphertext whose header is the additional data (RFC 9846, Section 5.2).</summary>
	public byte[] Seal(ContentType type, ReadOnlySpan<byte> content, ulong sequence)
	{
		int length = content.Length + 1 + TagLength;
		byte[] record = new byte[TlsRecord.HeaderLength + length];
		ReadOnlySpan<byte> header = [(byte)ContentType.ApplicationData, 3, 3, (byte)(length >> 8), (byte)length];
		header.CopyTo(record);
		Encrypt(type, content, sequence, header, record.AsSpan(TlsRecord.HeaderLength));
		return record;
	}

	/// <summary>Deprotects a record as the <paramref name="sequence" />th under these keys; null when it does not open.</summary>
	public (ContentType Type, byte[] Content)? TryOpen(TlsRecord record, ulong sequence)
	{
		if (record.Type is not ContentType.ApplicationData || record.Payload.Length <= TagLength)
		{
			return null;
		}

		ReadOnlySpan<byte> header = [(byte)record.Type, (byte)(record.Version >> 8), (byte)record.Version, (byte)(record.Payload.Length >> 8), (byte)record.Payload.Length];
		return TryDecrypt(sequence, header, record.Payload);
	}
}
