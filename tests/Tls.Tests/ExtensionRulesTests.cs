using Tls.Protocol;

namespace Tls.Tests;

/// <summary>
/// The messages that each extension this implementation knows may appear in, against the tables of the RFCs, for every type of <see cref="ExtensionType" /> in every message of <see cref="ExtensionContext" />.
/// TLS and DTLS place extensions alike.
/// </summary>
[RunsTls]
[RunsDtls]
public class ExtensionRulesTests
{
	private const ExtensionContext ClientHello = ExtensionContext.ClientHello;

	private const ExtensionContext ServerHello12 = ExtensionContext.ServerHello12;

	private const ExtensionContext ServerHello13 = ExtensionContext.ServerHello13;

	private const ExtensionContext HelloRetryRequest = ExtensionContext.HelloRetryRequest;

	private const ExtensionContext EncryptedExtensions = ExtensionContext.EncryptedExtensions;

	private const ExtensionContext CertificateRequest = ExtensionContext.CertificateRequest;

	private const ExtensionContext Certificate = ExtensionContext.Certificate;

	/// <summary>
	/// Where each known extension may appear: the TLS 1.3 column of RFC 9846, Table 1 and of the IANA registry, and for the 1.2 ServerHello the RFCs that define the 1.2 answers.
	/// </summary>
	private static readonly Dictionary<ExtensionType, ExtensionContext> Allowed = new()
	{
		// RFC 6066, Section 3; RFC 9846, Table 1, with CR for RFC 9261.
		[ExtensionType.ServerName] = ClientHello | ServerHello12 | EncryptedExtensions | CertificateRequest,
		// RFC 6066, Section 4; the IANA registry: "CH, EE".
		[ExtensionType.MaxFragmentLength] = ClientHello | ServerHello12 | EncryptedExtensions,
		// RFC 6066, Section 8; RFC 9846, Table 1: "CH, CR, CT".
		[ExtensionType.StatusRequest] = ClientHello | ServerHello12 | CertificateRequest | Certificate,
		// RFC 9846, Table 1: "CH, EE"; RFC 8422, Section 5.2 defines no answer in the 1.2 ServerHello.
		[ExtensionType.SupportedGroups] = ClientHello | EncryptedExtensions,
		// RFC 8422, Section 5.2: 1.2 alone.
		[ExtensionType.EcPointFormats] = ClientHello | ServerHello12,
		// RFC 9846, Table 1: "CH, CR".
		[ExtensionType.SignatureAlgorithms] = ClientHello | CertificateRequest,
		// RFC 5764, Section 4.1.1; RFC 9846, Table 1: "CH, EE".
		[ExtensionType.UseSrtp] = ClientHello | ServerHello12 | EncryptedExtensions,
		// RFC 7301, Section 3.1; RFC 9846, Table 1: "CH, EE".
		[ExtensionType.ApplicationLayerProtocolNegotiation] = ClientHello | ServerHello12 | EncryptedExtensions,
		// RFC 6962, Section 3.3.1; RFC 9846, Table 1: "CH, CR, CT".
		[ExtensionType.SignedCertificateTimestamp] = ClientHello | ServerHello12 | CertificateRequest | Certificate,
		// RFC 7250, Section 4; RFC 9846, Table 1: "CH, EE".
		[ExtensionType.ClientCertificateType] = ClientHello | ServerHello12 | EncryptedExtensions,
		[ExtensionType.ServerCertificateType] = ClientHello | ServerHello12 | EncryptedExtensions,
		// RFC 7685, Section 3: the server does not echo it; RFC 9846, Table 1: "CH".
		[ExtensionType.Padding] = ClientHello,
		// RFC 7627, Section 5.1: 1.2 alone.
		[ExtensionType.ExtendedMasterSecret] = ClientHello | ServerHello12,
		// RFC 8879, Sections 3 and 7.1 list ClientHello and CertificateRequest for TLS 1.3 and require TLS 1.2 peers to ignore the extension.
		[ExtensionType.CompressCertificate] = ClientHello | ServerHello12 | CertificateRequest,
		// RFC 8449, Section 4; RFC 9846, Table 1: "CH, EE".
		[ExtensionType.RecordSizeLimit] = ClientHello | ServerHello12 | EncryptedExtensions,
		// RFC 5077, Section 3.2: 1.2 alone.
		[ExtensionType.SessionTicket] = ClientHello | ServerHello12,
		// RFC 9846, Table 1: "CH, SH".
		[ExtensionType.PreSharedKey] = ClientHello | ServerHello13,
		// RFC 9846, Table 1: "CH, SH, HRR".
		[ExtensionType.SupportedVersions] = ClientHello | ServerHello13 | HelloRetryRequest,
		// RFC 9846, Table 1: "CH, HRR".
		[ExtensionType.Cookie] = ClientHello | HelloRetryRequest,
		// RFC 9846, Table 1: "CH".
		[ExtensionType.PskKeyExchangeModes] = ClientHello,
		// RFC 9846, Table 1: "CH, CR".
		[ExtensionType.CertificateAuthorities] = ClientHello | CertificateRequest,
		// RFC 9846, Table 1: "CH".
		[ExtensionType.PostHandshakeAuth] = ClientHello,
		// RFC 9846, Table 1: "CH, CR".
		[ExtensionType.SignatureAlgorithmsCert] = ClientHello | CertificateRequest,
		// RFC 9846, Table 1: "CH, SH, HRR".
		[ExtensionType.KeyShare] = ClientHello | ServerHello13 | HelloRetryRequest,
		// RFC 9146, Section 3 and the IANA registry: "CH, SH".
		[ExtensionType.ConnectionId] = ClientHello | ServerHello12 | ServerHello13,
		// RFC 9853, Section 3 negotiates RRC in ClientHello and ServerHello.
		[ExtensionType.ReturnRoutabilityCheck] = ClientHello | ServerHello12 | ServerHello13,
		// draft-ietf-tls-trust-anchor-ids-08, Section 12.1: "CH, EE, CR, CT".
		[ExtensionType.TrustAnchors] = ClientHello | EncryptedExtensions | CertificateRequest | Certificate,
		// RFC 9849, Section 11.1: "CH", in the EncodedClientHelloInner alone.
		[ExtensionType.EchOuterExtensions] = ClientHello,
		// RFC 9849, Section 11.1: "CH, HRR, EE".
		[ExtensionType.EncryptedClientHello] = ClientHello | HelloRetryRequest | EncryptedExtensions,
		// RFC 5746, Section 3.2: 1.2 alone.
		[ExtensionType.RenegotiationInfo] = ClientHello | ServerHello12
	};

	[Test]
	[Covers("9846-4.3-7")]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-12.1-C1")]
	public async Task KnownExtension_InAMessageThatCannotCarryIt_IsRefusedWithIllegalParameter()
	{
		List<string> wrong = [];
		foreach (ExtensionType type in Enum.GetValues<ExtensionType>())
		{
			if (!Allowed.TryGetValue(type, out ExtensionContext allowed))
			{
				wrong.Add($"{type}: no row in the table of this test");
				continue;
			}

			foreach (ExtensionContext context in Enum.GetValues<ExtensionContext>())
			{
				TlsAlertDescription? alert = Alert(() => ExtensionRules.CheckContext(new Extension(type, []), context));
				TlsAlertDescription? expected = (allowed & context) is 0 ? TlsAlertDescription.IllegalParameter : null;
				if (alert != expected)
				{
					wrong.Add($"{type} in {context}: {alert?.ToString() ?? "allowed"}, not {expected?.ToString() ?? "allowed"}");
				}
			}
		}

		// RFC 9846, Section 4.3: "If an implementation receives an extension which it recognizes and which is not specified for the message in which it appears, it MUST abort the handshake with an "illegal_parameter" alert."
		await Assert.That(wrong).IsEmpty();
	}

	[Test]
	[Covers("5246-7.4.1.4-2")]
	public async Task ExtensionOfA12ServerHello_IsRefusedWithUnsupportedExtensionFirst_WhenItWasNotRequested()
	{
		ExtensionType[] types = Enum.GetValues<ExtensionType>();
		List<ExtensionType> notRequested = [.. types.Where(static type => Alert(() => ExtensionRules.CheckAnswer(new Extension(type, []), ServerHello12, [])) is not TlsAlertDescription.UnsupportedExtension)];
		List<ExtensionType> misplaced = [.. types.Where(static type => (Allowed[type] & ServerHello12) is 0 && Alert(() => ExtensionRules.CheckAnswer(new Extension(type, []), ServerHello12, [new Extension(type, [])])) is not TlsAlertDescription.IllegalParameter)];

		// RFC 5246, Section 7.4.1.4: "If a client receives an extension type in ServerHello that it did not request in the associated ClientHello, it MUST abort the handshake with an unsupported_extension fatal alert.", whichever messages it belongs in.
		await Assert.That(notRequested).IsEmpty();
		// One that the client did request, as it offers 1.3 too, but that no 1.2 ServerHello carries.
		await Assert.That(misplaced).IsEmpty();
	}

	[Test]
	[Covers("draft-ietf-tls-trust-anchor-ids-08-5.1-2")]
	public async Task TrustAnchors_AreEmptyInACertificateAlone()
	{
		Extension[] requested = [new(ExtensionType.TrustAnchors, [0, 0])];
		Extension empty = new(ExtensionType.TrustAnchors, []);
		// A list of one ID, 1.
		Extension list = new(ExtensionType.TrustAnchors, [0, 2, 1, 1]);

		await Assert.That(Alert(() => ExtensionRules.CheckAnswer(empty, Certificate, requested))).IsNull();
		await Assert.That(Alert(() => ExtensionRules.CheckAnswer(list, Certificate, requested))).IsEqualTo(TlsAlertDescription.DecodeError);
		await Assert.That(Alert(() => ExtensionRules.CheckAnswer(list, EncryptedExtensions, requested))).IsNull();
	}

	[Test]
	[CoversIndirectly("9846-4.4.2-7")]
	[Arguments((ushort)0x0a0a)]
	[Arguments((ushort)0x1234)]
	[Arguments((ushort)0xfffe)]
	public async Task UnknownExtension_PassesInEveryMessage(ushort type)
	{
		// A GREASE type and two that no RFC assigns.
		List<ExtensionContext> refused = [.. Enum.GetValues<ExtensionContext>().Where(context => Alert(() => ExtensionRules.CheckContext(new Extension(type, []), context)) is not null)];

		await Assert.That(refused).IsEmpty();
	}

	private static TlsAlertDescription? Alert(Action check)
	{
		try
		{
			check();
			return null;
		}
		catch (AlertException exception)
		{
			return exception.Alert;
		}
	}
}
