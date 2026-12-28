using CryptoBase.X509;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// The lists of trust anchor IDs in trust_anchors: the one that a ClientHello or a CertificateRequest asks with, and the one that EncryptedExtensions answer with (draft-ietf-tls-trust-anchor-ids-08, Section 5.1).
/// TLS and DTLS write and parse them alike.
/// </summary>
[RunsTls]
[RunsDtls]
public class TrustAnchorIdListTests
{
	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-C1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-C2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-2")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-4")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-8-6")]
	[Arguments("00020101", "1")]
	// 2^224-1, whose one component takes all of the 32 bytes that an ID may have.
	[Arguments("002120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "26959946667150639794667015087019630673637144422540572481103610249215")]
	// An order of preference, which is that of neither the numbers nor the lengths, in either direction.
	[Arguments("000c0481fd590101010481fd5902", "32473.1 1 32473.2")]
	public async Task List_HoldsItsIdsInTheOrderGiven(string hex, string ids)
	{
		byte[] data = Convert.FromHexString(hex);

		IReadOnlyList<TrustAnchorId> parsed = ExtensionCodec.ParseTrustAnchorIds(data, allowEmpty: false);

		await Assert.That(string.Join(' ', parsed)).IsEqualTo(ids);
		await Assert.That(ExtensionCodec.WriteTrustAnchorIds(parsed)).IsSequenceEqualTo(data);
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-1")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-4-C1")]
	[Arguments("no data", "")]
	[Arguments("a list shorter than its length", "00030101")]
	[Arguments("a byte after the list", "0002010100")]
	[Arguments("an ID shorter than its length", "00020201")]
	[Arguments("an empty ID", "000100")]
	[Arguments("an ID of 33 bytes", "002221010101010101010101010101010101010101010101010101010101010101010101")]
	[Arguments("a first component with a leading zero", "0003028001")]
	[Arguments("a later component with a leading zero", "00060581fd598001")]
	[Arguments("a component without its last byte", "00050481fd5981")]
	public async Task MalformedList_FailsTheMessageThatHoldsIt_WithDecodeError(string fault, string hex)
	{
		byte[] data = Convert.FromHexString(hex);

		// RFC 9846, Section 6.2: a message "could not be decoded because some field was out of the specified range or the length of the message was incorrect."
		await Assert.That(Alert(() => ExtensionCodec.ParseTrustAnchorIds(data, allowEmpty: false))).IsEqualTo(TlsAlertDescription.DecodeError).Because(fault);
		// The client reads the IDs of a CertificateRequest only when it chooses a certificate, which the application may do for it.
		await Assert.That(Alert(() => ParseCertificateRequest(data))).IsEqualTo(TlsAlertDescription.DecodeError).Because(fault);
	}

	/// <summary>Parses a CertificateRequest with the content of trust_anchors(51764).</summary>
	private static CertificateRequestMessage ParseCertificateRequest(byte[] trustAnchors)
	{
		BufferWriter writer = new();
		writer.WriteVector8([]);
		// signature_algorithms, which a CertificateRequest must have, of ecdsa_secp256r1_sha256.
		Extension.WriteList(writer, [new Extension(ExtensionType.SignatureAlgorithms, [0, 2, 4, 3]), new Extension(51764, trustAnchors)]);
		return CertificateRequestMessage.Parse13(writer.WrittenSpan);
	}

	private static TlsAlertDescription? Alert(Action parse)
	{
		try
		{
			parse();
			return null;
		}
		catch (AlertException exception)
		{
			return exception.Alert;
		}
	}
}
