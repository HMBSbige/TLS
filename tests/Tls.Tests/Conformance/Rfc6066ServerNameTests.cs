using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;
using static Tls.Tests.Conformance.ConformanceHandshake;
using static Tls.Tests.Conformance.HandshakeEdits;

namespace Tls.Tests.Conformance;

/// <summary>server_name in full and resumed handshakes (RFC 6066, Sections 1.1 and 3), over TLS and DTLS.</summary>
public class Rfc6066ServerNameTests : DtlsTestBase
{
	[Test]
	[Covers("6066-3-9")]
	[Covers("6066-3-10")]
	[Covers("6066-3-11")]
	[MatrixDataSource]
	public async Task ServerNameThatSelectedTheContextOrCheckedTheCertificate_IsAcknowledgedWithAnEmptyExtension(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(false, true)] bool contextSelected)
	{
		using TlsConfigurationBase? selected = contextSelected ? ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions()) : null;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), contextSelected ? new DtlsServerOptions() : ServerOptions()) { SelectedConfiguration = selected };
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// 6066-3-10: a server that used the name "SHALL include an extension of type "server_name" in the (extended) server hello", the EncryptedExtensions in 1.3; 6066-3-11: "The "extension_data" field of this extension SHALL be empty."
		// 6066-3-9 applies when SNI affects certificate policy.
		// Without AllowUnrecognizedServerName, matching the name determines whether the sole certificate can be sent.
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerName))).IsEqualTo("");
	}

	[Test]
	[Covers("6066-3-9")]
	[Covers("6066-3-10")]
	[Covers("6066-3-11")]
	[Arguments(TestProtocol.Tls12, false)]
	[Arguments(TestProtocol.Tls12, true)]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls12, false)]
	[Arguments(TestProtocol.Dtls12, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task CertificateSelectedByTheServerName_IsAcknowledged(TestProtocol protocol, bool allowUnrecognizedServerName)
	{
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned("CN=other.example", static names => names.AddDnsName("other.example"));
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.ServerCertificateContexts = [TestCredentials.Context(other), TestCredentials.Context(Cert)];
		serverOptions.AllowUnrecognizedServerName = allowUnrecognizedServerName;
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), serverOptions);
		List<Extension> answered = CaptureServerExtensions(peers.Server);

		peers.Handshake();

		// 6066-3-9, 6066-3-10: the name selected the certificate of localhost over the one listed first, so the server acknowledges it.
		await Assert.That(peers.Server.LocalCertificate?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		await Assert.That(Hex(Extension.Find(answered, ExtensionType.ServerName))).IsEqualTo("");
	}

	[Test]
	[Covers("6066-3-10")]
	[Arguments(TestProtocol.Tls12, "one certificate that goes whatever the name")]
	[Arguments(TestProtocol.Tls13, "one certificate that goes whatever the name")]
	[Arguments(TestProtocol.Dtls12, "one certificate that goes whatever the name")]
	[Arguments(TestProtocol.Dtls13, "one certificate that goes whatever the name")]
	[Arguments(TestProtocol.Tls12, "a certificate that does not name it")]
	[Arguments(TestProtocol.Tls13, "a certificate that does not name it")]
	[Arguments(TestProtocol.Dtls12, "a certificate that does not name it")]
	[Arguments(TestProtocol.Dtls13, "a certificate that does not name it")]
	[Arguments(TestProtocol.Tls12, "no server name")]
	[Arguments(TestProtocol.Tls13, "no server name")]
	[Arguments(TestProtocol.Dtls12, "no server name")]
	[Arguments(TestProtocol.Dtls13, "no server name")]
	[Arguments(TestProtocol.Tls12, "a raw public key")]
	[Arguments(TestProtocol.Tls13, "a raw public key")]
	[Arguments(TestProtocol.Dtls12, "a raw public key")]
	[Arguments(TestProtocol.Dtls13, "a raw public key")]
	[Arguments(TestProtocol.Tls12, "an external PSK")]
	[Arguments(TestProtocol.Tls13, "an external PSK")]
	[Arguments(TestProtocol.Dtls12, "an external PSK")]
	[Arguments(TestProtocol.Dtls13, "an external PSK")]
	public async Task ServerNameThatSettledNothing_IsNotAcknowledged(TestProtocol protocol, string authentication)
	{
		using X509Certificate2 other = TestCertificateFactory.CreateEcdsaSelfSigned("CN=other.example", static names => names.AddDnsName("other.example"));
		using X509Certificate2 third = TestCertificateFactory.CreateEcdsaSelfSigned("CN=third.example", static names => names.AddDnsName("third.example"));
		using ECDsa serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
		byte[] pinned = serverKey.ExportSubjectPublicKeyInfo();
		DtlsClientOptions clientOptions = ClientOptions(protocol);
		DtlsServerOptions serverOptions = ServerOptions();
		switch (authentication)
		{
			case "one certificate that goes whatever the name":
				serverOptions.AllowUnrecognizedServerName = true;
				break;
			case "a certificate that does not name it":
				// Neither certificate names localhost, so the first goes as for a name that the server does not recognize.
				serverOptions.ServerCertificateContexts = [TestCredentials.Context(other), TestCredentials.Context(third)];
				serverOptions.AllowUnrecognizedServerName = true;
				clientOptions.CertificateValidator = TestValidators.AcceptAny;
				break;
			case "no server name":
				break;
			case "a raw public key":
				serverOptions = new DtlsServerOptions { ServerRawPublicKeys = [TestCredentials.Key(serverKey)] };
				clientOptions.ServerCertificateTypes = [TlsCertificateType.RawPublicKey];
				clientOptions.RawPublicKeyValidationCallback = (_, key) => key.Encoded.Span.SequenceEqual(pinned);
				break;
			case "an external PSK":
				// The server has a certificate that names localhost beside the PSK, which authenticates the handshake instead.
				clientOptions = PskClientOptions(protocol, protocol.Versions is DtlsProtocols.Dtls12 ? TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 : null);
				clientOptions.TargetHost = "localhost";
				serverOptions = PskServerOptions();
				serverOptions.ServerCertificateContexts = [TestCredentials.Context(Cert)];
				break;
			default:
				throw new ArgumentOutOfRangeException(nameof(authentication), authentication, null);
		}

		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		List<Extension> answered = CaptureServerExtensions(peers.Server);
		if (authentication is "no server name")
		{
			peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Without(extensions, ExtensionType.ServerName), protocol.IsStream);
		}

		peers.Handshake();

		// 6066-3-10 asks for the extension "in this event" alone, that of a server that used the name to guide its choices (6066-3-9).
		await Assert.That(peers.Server.Core.TargetHostName).IsEqualTo(authentication is "no server name" ? null : "localhost");
		await Assert.That(peers.Server.PskIdentity.Length is not 0).IsEqualTo(authentication is "an external PSK");
		await Assert.That(Extension.Find(answered, ExtensionType.ServerName)).IsNull();
	}

	[Test]
	[Covers("6066-1.1-4")]
	[Covers("6066-3-15")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumedHandshake_DoesNotAcknowledgeTheServerName(TestProtocol protocol)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase routingConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, new DtlsServerOptions());
		using TlsConfigurationBase selected = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		using (ProtocolPeers first = new(protocol, clientConfiguration, routingConfiguration) { SelectedConfiguration = selected })
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, routingConfiguration) { SelectedConfiguration = selected };
		List<Extension> answered = CaptureServerExtensions(peers.Server);
		peers.Handshake();

		// 6066-3-15: "When resuming a session, the server MUST NOT include a server_name extension in the server hello"; 6066-1.1-4: the server resuming "MUST ignore the extensions and send a server hello containing none of the extension types".
		await Assert.That(peers.Server.IsResumed).IsTrue();
		await Assert.That(Extension.Find(answered, ExtensionType.ServerName)).IsNull();
	}

	[Test]
	[Covers("6066-1.1-4")]
	[Covers("6066-3-15")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ResumedServerHelloThatAcknowledgesTheServerName_IsRefusedWithIllegalParameter(TestProtocol protocol)
	{
		using ProtocolEndpoints endpoints = new(protocol, ClientOptions(protocol), ServerOptions());
		endpoints.Connect().Dispose();
		using ProtocolPeers peers = endpoints.CreatePeers();
		peers.Server.Core.OutgoingMessageFilter = EditServerHelloExtensions(static extensions => [.. extensions, new Extension(ExtensionType.ServerName, [])]);

		TlsAlertDescription? alert = Refusal(peers, peers.Client);

		// 6066-3-15: "When resuming a session, the server MUST NOT include a server_name extension in the server hello".
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6066-1.1-3")]
	[Covers("6066-3-14")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumptionUnderAnotherServerName_IsAFullHandshake(TestProtocol protocol)
	{
		DtlsServerOptions serverOptions = ServerOptions();
		serverOptions.AllowUnrecognizedServerName = true;
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, serverOptions);
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration))
		{
			first.Handshake();
		}

		using ProtocolPeers peers = new(protocol, clientConfiguration, serverConfiguration);
		// The ticket issued for localhost goes with another name.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.ServerName, ExtensionCodec.WriteServerName("other.example"))), protocol.IsStream);
		peers.Handshake();

		// 6066-3-14 requires a full handshake when a resumption offer changes the server name.
		await Assert.That(peers.Server.Core.TargetHostName).IsEqualTo("other.example");
		await Assert.That(peers.Server.IsResumed).IsFalse();
		await Assert.That(peers.Client.IsResumed).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("5246-7.4.1.4-5")]
	[Covers("6066-1.1-2")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls12)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ResumingClientHello_SendsTheExtensionsOfAFullOne(TestProtocol protocol)
	{
		using TlsConfigurationBase clientConfiguration = ProtocolPeers.CreateClientConfiguration(protocol, ClientOptions(protocol));
		using TlsConfigurationBase serverConfiguration = ProtocolPeers.CreateServerConfiguration(protocol, ServerOptions());
		List<ushort> full = [.. ClientHelloIn(protocol, ProtocolPeers.FirstFlight(clientConfiguration)).Extensions.Select(static extension => extension.Type)];
		using (ProtocolPeers first = new(protocol, clientConfiguration, serverConfiguration))
		{
			first.Handshake();
		}

		ClientHello resuming = ClientHelloIn(protocol, ProtocolPeers.FirstFlight(clientConfiguration));

		// 6066-1.1-2, 5246-7.4.1.4-5: a client resuming "SHOULD send the same extensions as it would send if it were not attempting resumption", server_name among them; 1.3 adds only pre_shared_key, which carries the ticket.
		List<ushort> types = [.. resuming.Extensions.Select(static extension => extension.Type).Where(static type => type is not (ushort)ExtensionType.PreSharedKey)];
		await Assert.That(string.Join(",", types.Order())).IsEqualTo(string.Join(",", full.Order()));
		await Assert.That(resuming.FindExtension(protocol.Versions is DtlsProtocols.Dtls12 ? ExtensionType.SessionTicket : ExtensionType.PreSharedKey)).IsNotNull().And.IsNotEmpty();
		await Assert.That(types).Contains((ushort)ExtensionType.ServerName);
	}

	[Test]
	[Covers("6066-3-3")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ClientHello_NamesOneHostName(TestProtocol protocol)
	{
		byte[] serverName = FirstClientHello(protocol, ClientOptions(protocol)).FindExtension(ExtensionType.ServerName) ?? throw new InvalidOperationException("No server_name.");

		// 6066-3-3: "The ServerNameList MUST NOT contain more than one name of the same name_type": one host_name (0), of nine bytes.
		await Assert.That(Convert.ToHexString(serverName)).IsEqualTo("000C000009" + Convert.ToHexString(Encoding.ASCII.GetBytes("localhost")));
	}

	[Test]
	[Covers("6066-3-3")]
	[MatrixDataSource]
	public async Task ServerNameListWithTwoNamesOfOneType_IsRefusedWithIllegalParameter(
		[Matrix(TestProtocol.Tls12, TestProtocol.Tls13, TestProtocol.Dtls12, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(false, true)] bool unknownType)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// Two host names, or two names of a future type 7, which the server cannot read, beside one host name.
		byte[] list = unknownType ? ServerNameList((7, "future name"), (0, "localhost"), (7, "other name")) : ServerNameList((0, "localhost"), (0, "localhost"));
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(extensions => Replace(extensions, new Extension(ExtensionType.ServerName, list)), protocol.IsStream);

		TlsAlertDescription? alert = Refusal(peers, peers.Server);

		// 6066-3-3 holds for every name_type; RFC 9846, Section 4.3 has a malformed extension refused with illegal_parameter.
		await Assert.That(alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6066-3-6")]
	[Arguments(TestProtocol.Tls12)]
	[Arguments(TestProtocol.Dtls12)]
	public async Task ServerNameOfAnUnknownType_IsSkippedByItsLength(TestProtocol protocol)
	{
		using ProtocolPeers peers = new(protocol, ClientOptions(protocol), ServerOptions());
		// A name of a future type 7 ahead of the host name.
		peers.Client.Core.OutgoingMessageFilter = EditClientHelloExtensions(static extensions => Replace(extensions, new Extension(ExtensionType.ServerName, ServerNameList((7, "future name"), (0, "localhost")))), protocol.IsStream);

		peers.Handshake();

		// 6066-3-6: "all future data structures associated with new NameTypes MUST begin with a 16-bit length field", by which the server skips one.
		await Assert.That(peers.Server.Core.TargetHostName).IsEqualTo("localhost");
	}

	/// <summary>A ServerNameList: name_type, then a 16-bit length and the name (RFC 6066, Section 3).</summary>
	private static byte[] ServerNameList(params (byte Type, string Name)[] names)
	{
		List<byte> list = [];
		foreach ((byte type, string name) in names)
		{
			list.AddRange([type, (byte)(name.Length >> 8), (byte)name.Length, .. Encoding.ASCII.GetBytes(name)]);
		}

		return [(byte)(list.Count >> 8), (byte)list.Count, .. list];
	}
}
