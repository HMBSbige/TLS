using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>Adds a 1.3 Certificate, compressed with the first local algorithm that the peer's compress_certificate lists when that makes it shorter (RFC 8879, Section 4).</summary>
	/// <returns>The message type and body for the post-handshake authentication transcript, before any filter on CompressedCertificate.</returns>
	/// <remarks><see cref="OutgoingMessageFilter" /> processes the Certificate before compression and any resulting CompressedCertificate before transmission.</remarks>
	//= 8879-4-1 8879-5-1
	private (HandshakeType Type, byte[] Body) AddCertificate13(OutgoingFlight flight, byte[] certificate, List<ushort>? peerAlgorithms, ulong epoch)
	{
		certificate = OutgoingMessageFilter?.Invoke(HandshakeType.Certificate, certificate) ?? certificate;
		(HandshakeType type, byte[] body) = CertificateCompression.Encode(certificate, CertificateCompression.Select(_settings.CertificateCompressionAlgorithms, peerAlgorithms), _settings.CompressedCertificates);
		AddMessage(flight, type, body, epoch, filtered: type is HandshakeType.Certificate);
		return (type, body);
	}

	/// <summary>Returns the Certificate body of <paramref name="message" />, decompressing a CompressedCertificate.</summary>
	/// <remarks>The transcript takes the message as received, not the decompressed body.</remarks>
	//= 8879-4-1 8879-4-3 8879-5-1 8879-5-7
	private byte[] ReadCertificate13(HandshakeMessage message)
	{
		if (message.Type is HandshakeType.Certificate)
		{
			return message.Body;
		}

		if (_settings.CertificateDecompressionAlgorithms.Length is 0)
		{
			throw AlertException.Unexpected("A CompressedCertificate arrived, but no compress_certificate was sent.");
		}

		return CertificateCompression.Decompress(message.Body, _settings.CertificateDecompressionAlgorithms, _options.MaxHandshakeMessageSize);
	}
}
