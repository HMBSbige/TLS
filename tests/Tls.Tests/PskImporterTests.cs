using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

/// <summary>External PSKs imported into TLS 1.3 and DTLS 1.3 (RFC 9258), which UsePskImporter turns on at both ends.</summary>
public class PskImporterTests : DtlsTestBase
{
	private static readonly byte[] Context = "client=a;server=b"u8.ToArray();

	private static readonly string Device1 = Convert.ToHexStringLower("device-1"u8);

	/// <summary>
	/// RFC 9258 has no test vectors.
	/// Independent DTLS 1.3 vectors for <see cref="ProtocolTestBase.PskKey" />, identity "device-1", and <see cref="Context" /> cover the ImportedIdentity, imported PSK, and binder key (RFC 9258, Sections 5.1 and 5.2).
	/// </summary>
	private static readonly (HashKind Hash, string Identity, string Key, string BinderKey)[] Vectors =
	[
		(HashKind.Sha256, "00086465766963652d310011636c69656e743d613b7365727665723d62fefc0001",
			"3f8d04e88d5520fd6dd8cad6de6ec0216ecf85e7599be608f3b80a11d02bfa7c",
			"978212a8d11cc03c24d707646146f0d73794c0f37185ba78c8b5d211dd8a15fc"),
		(HashKind.Sha384, "00086465766963652d310011636c69656e743d613b7365727665723d62fefc0002",
			"b59738a2acba8bbee92d79e66b7661ed16c50a860f0728a8d0c457fc7b97218ace6b8b954b0062aba069c219d80c6844",
			"13a238b9633ab09ce9c3112bf1354c8fdf1243356b03aa3dc34e946c3e86509b0e4cb2698ed60d4539a05537e6bbff19")
	];

	/// <summary>
	/// The ImportedIdentity and ipskx of the same PSK, external identity and context imported for TLS 1.3, whose target_protocol is 0x0304 and whose label prefix is "tls13 " (RFC 9258, Section 5.1).
	/// They come from a Python program, apart from the library, that builds the ImportedIdentity and each HkdfLabel by hand over hmac and hashlib, and that gives those of <see cref="Vectors" /> for DTLS 1.3.
	/// </summary>
	private static readonly (HashKind Hash, string Identity, string Key)[] TlsVectors =
	[
		(HashKind.Sha256, "00086465766963652d310011636c69656e743d613b7365727665723d6203040001",
			"e6c8e93473c153725fbe084744d95c701972d09fbc738c7b7f83d01df86e3a0c"),
		(HashKind.Sha384, "00086465766963652d310011636c69656e743d613b7365727665723d6203040002",
			"dd1b735b3f7d553bc88c73c357b775442a2d3bfadb68c9f1a0aab4b2d4a7fa4d5ee2c447f038047d34a5b332ee1ba9bc")
	];

	/// <summary>The ImportedIdentity and ipskx of each target KDF for the protocol.</summary>
	private static (HashKind Hash, string Identity, string Key)[] VectorsOf(TestProtocol protocol)
	{
		return protocol.IsStream ? TlsVectors : [.. Vectors.Select(static vector => (vector.Hash, vector.Identity, vector.Key))];
	}

	private static DtlsClientOptions ImporterClientOptions(DtlsProtocols protocols = DtlsProtocols.Dtls13, params TlsCipherSuite[] suites)
	{
		return ImporterClientOptions(TestProtocol.Dtls.WithVersions(protocols), suites);
	}

	/// <summary>A client of <paramref name="protocol" /> that imports the external PSK of device-1 with <see cref="Context" />, with <paramref name="suites" /> alone when given.</summary>
	private static DtlsClientOptions ImporterClientOptions(TestProtocol protocol, params TlsCipherSuite[] suites)
	{
		return new DtlsClientOptions
		{
			PskIdentity = "device-1"u8.ToArray(),
			PskKey = PskKey,
			UsePskImporter = true,
			PskImporterContext = Context,
			EnabledProtocols = protocol.Versions,
			CipherSuites = suites is [] ? null : [.. suites]
		};
	}

	/// <summary>A server that resolves device-1 to <see cref="ProtocolTestBase.PskKey" /> and records each identity it is asked for.</summary>
	private static DtlsServerOptions ImporterServerOptions(List<string> asked, bool usePskImporter = true)
	{
		return new DtlsServerOptions
		{
			PskKeyResolver = (identity, _) =>
			{
				lock (asked)
				{
					asked.Add(Convert.ToHexStringLower(identity.Span));
				}

				return ValueTask.FromResult(identity.Span.SequenceEqual("device-1"u8) ? new ReadOnlyMemory<byte>?(PskKey) : null);
			},
			UsePskImporter = usePskImporter,
			PskImporterContext = usePskImporter ? Context : ReadOnlyMemory<byte>.Empty
		};
	}

	[Test]
	[Covers("9257-6-8")]
	[MatrixDataSource]
	public async Task ImportedIdentityAndKey_MatchTheVectorsAndTheFormulaOfRfc9258([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(0, 1)] int vector)
	{
		(HashKind hash, string identityHex, string keyHex) = VectorsOf(protocol)[vector];
		byte[] identity = PskImporter.EncodeIdentity("device-1"u8, Context, hash, protocol.IsStream);
		byte[] key = PskImporter.Import(PskKey, identity, hash, protocol.IsStream);

		// RFC 9258, Section 5.1, step by step with the platform's HKDF: epskx = HKDF-Extract(0, epsk) with the EPSK's hash, SHA-256, then ipskx = HKDF-Expand-Label(epskx, "derived psk", Hash(ImportedIdentity), L) with the label prefix of the target protocol and L of the target KDF.
		byte[] epskx = HKDF.Extract(HashAlgorithmName.SHA256, PskKey, new byte[32]);
		int length = hash is HashKind.Sha256 ? 32 : 48;
		string prefix = protocol.IsStream ? "tls13 " : "dtls13";
		byte[] expected = HKDF.Expand(HashAlgorithmName.SHA256, epskx, length, HkdfLabel(length, prefix + "derived psk", SHA256.HashData(identity)));

		await Assert.That(Convert.ToHexStringLower(identity)).IsEqualTo(identityHex);
		await Assert.That(Convert.ToHexStringLower(key)).IsEqualTo(keyHex);
		await Assert.That(Convert.ToHexStringLower(key)).IsEqualTo(Convert.ToHexStringLower(expected));
	}

	[Test]
	[Covers("9257-6-8")]
	public async Task ClientHello_OffersAnImportedIdentityForEachHash_WithImpBinders()
	{
		using DtlsEngine client = ClientEngine(ImporterClientOptions(DtlsProtocols.Dtls13, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256));
		client.Handshake([], out _);
		ClientHelloVerifier.InitialHello initial = ClientHelloVerifier.TryParse(SessionPump.Drain(client).Single()) ?? throw new InvalidOperationException("Not a ClientHello.");
		(List<PskIdentity> identities, List<byte[]> binders, int bindersSize) = ExtensionCodec.ParseClientPreSharedKey(initial.Hello.Extensions[^1].Data);
		// The binders cover the ClientHello up to the binders list, with a TLS handshake header (RFC 9147, Section 5.2).
		byte[] partial = [1, (byte)(initial.Body.Length >> 16), (byte)(initial.Body.Length >> 8), (byte)initial.Body.Length, .. initial.Body.AsSpan(0, initial.Body.Length - bindersSize)];

		// RFC 9258, Section 5.1: one imported identity for each hash of the suites offered, two for three suites, and the external identity is not offered as it is.
		await Assert.That(string.Join(",", identities.Select(static identity => Convert.ToHexStringLower(identity.Identity)))).IsEqualTo(string.Join(",", Vectors.Select(static vector => vector.Identity)));
		await Assert.That(identities).All(static identity => identity.ObfuscatedTicketAge is 0);
		for (int index = 0; index < Vectors.Length; ++index)
		{
			// RFC 9258, Section 5.2: the binder key comes from "imp binder", and the binder is a Finished MAC with it (RFC 9846, Section 4.3.11.2).
			HashAlgorithmName name = Vectors[index].Hash is HashKind.Sha256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
			byte[] binderKey = Convert.FromHexString(Vectors[index].BinderKey);
			byte[] finishedKey = HKDF.Expand(name, binderKey, binderKey.Length, HkdfLabel(binderKey.Length, "dtls13finished", []));
			byte[] expected = name == HashAlgorithmName.SHA256 ? HMACSHA256.HashData(finishedKey, SHA256.HashData(partial)) : HMACSHA384.HashData(finishedKey, SHA384.HashData(partial));
			await Assert.That(Convert.ToHexStringLower(binders[index])).IsEqualTo(Convert.ToHexStringLower(expected));
		}
	}

	[Test]
	[Covers("9257-6-8")]
	[Covers("9257-6-9")]
	[Covers("9846-4.3.11-3")]
	[MatrixDataSource]
	public async Task Handshake_WithTheImporterAtBothEnds_AuthenticatesWithTheImportedPsk([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384)] TlsCipherSuite suite)
	{
		// The client offers one suite, so the imported PSK must be bound to that suite's hash, SHA-384 included (RFC 9258, Section 5.1).
		// External PSKs default to SHA-256 unless a different hash is specified (RFC 9846, Section 4.3.11).
		List<string> asked = [];
		using ProtocolPeers peers = new(protocol, ImporterClientOptions(protocol, suite), ImporterServerOptions(asked));
		peers.Handshake();

		// The resolver looks up the external identity; the server erases the key it returned once it has imported it.
		await Assert.That(string.Join(",", asked)).IsEqualTo(Device1);
		await Assert.That(Convert.ToHexStringLower(peers.Server.Core.PskIdentity.Span)).IsEqualTo(Device1);
		await Assert.That(peers.Server.NegotiatedCipherSuite).IsEqualTo(suite);
		await Assert.That(peers.Client.GetRemoteCertificate()).IsNull();
		await Assert.That(peers.Server.Core.HoldsPreSharedKey).IsFalse();
		await AssertRoundTripAsync(peers);
	}

	[Test]
	public async Task Transports_WithTheImporterAtBothEnds_Connect(CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ImporterClientOptions());
		List<string> asked = [];
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(ImporterServerOptions(asked));

		(DtlsTransport client, DtlsTransport server) = await ConnectAsync(clientContext, serverContext, cancellationToken);
		await using (client)
		await using (server)
		{
			await Assert.That(string.Join(",", asked)).IsEqualTo(Device1);
			await Assert.That(client.ConnectionInfo?.RemoteCertificate).IsNull();
			await AssertRoundTripAsync(client, server, cancellationToken);
		}
	}

	[Test]
	[Covers("9257-6-8")]
	[Arguments(TestProtocol.Tls)]
	[Arguments(TestProtocol.Dtls)]
	public async Task HandshakeOf12_WithTheImporter_UsesTheExternalPskAsItIs(TestProtocol protocol)
	{
		// RFC 9258, Section 5.1: "External PSKs MUST NOT be imported for (D)TLS 1.2 or prior versions."
		// Were the key imported at either end, the Finished messages would not verify.
		List<string> asked = [];
		DtlsServerOptions serverOptions = ImporterServerOptions(asked);
		serverOptions.EnabledProtocols = DtlsProtocols.Dtls12;
		using ProtocolPeers peers = new(protocol, ImporterClientOptions(protocol, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256), serverOptions);
		peers.Handshake();

		await Assert.That(peers.Server.NegotiatedProtocol).IsEqualTo(protocol.WithVersions(DtlsProtocols.Dtls12));
		await Assert.That(string.Join(",", asked)).IsEqualTo(Device1);
		await AssertRoundTripAsync(peers);
	}

	[Test]
	[Covers("9257-6-8")]
	[Covers("9846-4.3.11-6")]
	[Covers("9846-4.3.11-7")]
	[MatrixDataSource]
	public async Task ImporterAtOneEndOnly_LeavesTheIdentityUnknown([Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol, [Matrix(true, false)] bool clientImports, [Matrix(false, true)] bool serverHasCertificate)
	{
		DtlsClientOptions clientOptions = clientImports ? ImporterClientOptions(protocol) : PskClientOptions(protocol);
		clientOptions.TargetHost = "localhost";
		clientOptions.CertificateValidator = Trusting(Cert);
		List<string> asked = [];
		DtlsServerOptions serverOptions = ImporterServerOptions(asked, usePskImporter: !clientImports);
		serverOptions.ServerCertificateContexts = serverHasCertificate ? ServerOptions().ServerCertificateContexts : null;
		using ProtocolPeers peers = new(protocol, clientOptions, serverOptions);
		Exception? thrown = null;
		try
		{
			peers.Handshake();
		}
		catch (Exception exception)
		{
			thrown = exception;
		}

		// RFC 9258, Section 5.2: the endpoints use an external PSK only when both import it or neither does.
		// A server without the importer looks up each whole imported identity, the one for SHA-384 too once the one for SHA-256 is unknown (RFC 9846, Section 4.3.11); in DTLS the HelloRetryRequest of the cookie exchange fixed a SHA-256 suite, after which the client offers the PSK of that hash alone.
		// One with the importer does not take an identity that is not imported.
		string sha256 = Convert.ToHexStringLower(PskImporter.EncodeIdentity("device-1"u8, Context, HashKind.Sha256, protocol.IsStream));
		string sha384 = Convert.ToHexStringLower(PskImporter.EncodeIdentity("device-1"u8, Context, HashKind.Sha384, protocol.IsStream));
		await Assert.That(string.Join(",", asked)).IsEqualTo(!clientImports ? "" : protocol.IsStream ? $"{sha256},{sha384}" : sha256);
		if (serverHasCertificate)
		{
			// RFC 9846, Section 4.3.11: the unknown PSK is ignored for a certificate handshake.
			await Assert.That(thrown).IsNull();
			await Assert.That(peers.Client.GetRemoteCertificate()?.Thumbprint).IsEqualTo(Cert.Thumbprint);
		}
		else
		{
			// The alert of an unknown identity, which a wrong key also gets (RFC 9846, Section 6.2).
			await Assert.That((thrown as TlsException ?? thrown?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
		}
	}

	[Test]
	[Covers("9846-4.3.11-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task UnknownImportedIdentityBeforeAKnownOne_IsIgnored(TestProtocol protocol)
	{
		// The identities that a client imports for SHA-256 from a PSK that the server no longer knows and from the one it knows, the second bound with its imported key and the "imp binder" label (RFC 9258, Section 5.2).
		byte[] old = PskImporter.EncodeIdentity("old-device"u8, Context, HashKind.Sha256, protocol.IsStream);
		byte[] current = PskImporter.EncodeIdentity("device-1"u8, Context, HashKind.Sha256, protocol.IsStream);
		byte[] key = PskImporter.Import(PskKey, current, HashKind.Sha256, protocol.IsStream);
		PskIdentity[] identities = [new(old, 0), new(current, 0)];
		DtlsClientOptions clientOptions = ImporterClientOptions(protocol, TlsCipherSuite.TLS_AES_128_GCM_SHA256);
		// Offering only secp256r1 and asking for no cookie avoids a HelloRetryRequest, whose transcript the binders would cover too.
		clientOptions.KeyExchangeGroups = [TlsKeyExchangeGroup.Secp256r1];
		List<string> asked = [];
		using ProtocolPeers peers = new(protocol, clientOptions, WithCookie(protocol, ImporterServerOptions(asked), cookieRequired: false));
		peers.Client.Core.OutgoingMessageFilter = (type, body) => type is HandshakeType.ClientHello ? Conformance.HandshakeEdits.RebindPsk(body, identities, 1, key, PskKind.Imported, HashKind.Sha256, protocol.IsStream) : body;

		List<byte[]> answer = peers.DeliverTo(peers.Server, peers.Start());
		ServerHello? hello = Conformance.ConformanceHandshake.ReadServerHello(protocol, answer[0]);

		// RFC 9846, Section 4.3.11: the unknown PSK is ignored, and the server takes the next one, whose external identity it knows.
		await Assert.That(string.Join(",", asked)).IsEqualTo($"{Convert.ToHexStringLower("old-device"u8)},{Device1}");
		await Assert.That(hello?.FindExtension(ExtensionType.PreSharedKey) is { } selected ? ExtensionCodec.ParseUInt16(selected) : -1).IsEqualTo(1);
	}

	[Test]
	[Covers("9257-8-2")]
	[Covers("9257-8-3")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task ClientHelloForAnotherNode_IsAnUnknownIdentity(TestProtocol protocol)
	{
		// A ClientHello that names server b, reflected to its sender or rerouted to node c, which shares the PSK: the context that node c expects differs, so the handshake does not complete (RFC 9258, Appendix A; RFC 9257, Section 8).
		List<string> asked = [];
		DtlsServerOptions serverOptions = ImporterServerOptions(asked);
		serverOptions.PskImporterContext = "client=a;server=c"u8.ToArray();
		using ProtocolPeers peers = new(protocol, ImporterClientOptions(protocol), serverOptions);

		Exception? thrown = await Assert.That(peers.Handshake).Throws<Exception>();

		await Assert.That(asked).IsEmpty();
		await Assert.That((thrown as TlsException ?? thrown?.InnerException as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.DecryptError);
	}

	[Test]
	[Arguments(TestProtocol.Tls13, "", true)]
	[Arguments(TestProtocol.Tls13, "00", false)]
	[Arguments(TestProtocol.Tls13, "03040001", false)]
	[Arguments(TestProtocol.Tls13, "0001", false)]
	[Arguments(TestProtocol.Dtls13, "", true)]
	[Arguments(TestProtocol.Dtls13, "00", false)]
	[Arguments(TestProtocol.Dtls13, "fefc0001", false)]
	[Arguments(TestProtocol.Dtls13, "0001", false)]
	public async Task Server_FindsTheExternalIdentityOnlyInAWellFormedImportedIdentityForItsHandshake(TestProtocol protocol, string edit, bool found)
	{
		// Unedited, then a byte after the structure, the target protocol and KDF written twice, and only the target KDF written again.
		byte[] identity = [.. Convert.FromHexString(VectorsOf(protocol)[0].Identity), .. Convert.FromHexString(edit)];

		await Assert.That(Hex(PskImporter.FindExternalIdentity(identity, Context, HashKind.Sha256, protocol.IsStream))).IsEqualTo(found ? Device1 : null);
	}

	[Test]
	[Covers("9257-8-3")]
	[Covers("9846-4.3.11-4")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task Server_TakesOnlyTheTargetProtocolAndKdfOfItsHandshake(TestProtocol protocol)
	{
		byte[] identity = Convert.FromHexString(VectorsOf(protocol)[0].Identity);
		// The identity imported for the other protocol: 0x0304 for TLS 1.3 in place of 0xfefc for DTLS 1.3, or the other way round.
		byte[] otherProtocol = [.. identity];
		otherProtocol[^4] = protocol.IsStream ? (byte)0xfe : (byte)0x03;
		otherProtocol[^3] = protocol.IsStream ? (byte)0xfc : (byte)0x04;
		byte[] unknownKdf = [.. identity];
		unknownKdf[^2] = 0x12;
		unknownKdf[^1] = 0x34;
		byte[] noExternalIdentity = [0, 0, 0, 0, identity[^4], identity[^3], 0, 1];

		// RFC 9258, Section 5.1: target_protocol is the version the PSK is imported for, 0x0304 for TLS 1.3 and 0xfefc for DTLS 1.3, and target_kdf names the KDF, which must be the suite's.
		await Assert.That(Hex(PskImporter.FindExternalIdentity(identity, Context, HashKind.Sha256, protocol.IsStream))).IsEqualTo(Device1);
		await Assert.That(PskImporter.FindExternalIdentity(identity, Context, HashKind.Sha384, protocol.IsStream)).IsNull();
		await Assert.That(PskImporter.FindExternalIdentity(identity, "client=a"u8, HashKind.Sha256, protocol.IsStream)).IsNull();
		await Assert.That(PskImporter.FindExternalIdentity(otherProtocol, Context, HashKind.Sha256, protocol.IsStream)).IsNull();
		await Assert.That(PskImporter.FindExternalIdentity(unknownKdf, Context, HashKind.Sha256, protocol.IsStream)).IsNull();
		await Assert.That(PskImporter.FindExternalIdentity(noExternalIdentity, [], HashKind.Sha256, protocol.IsStream)).IsNull();
	}

	[Test]
	[Covers("9257-6-9")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls, true)]
	public async Task ClientContext_KeepsTheMainPskOnlyFor12PskSuites(TestProtocol protocol, bool kept)
	{
		DtlsClientOptions options = ImporterClientOptions(protocol.Versions, TlsCipherSuite.TLS_AES_128_GCM_SHA256, TlsCipherSuite.TLS_AES_256_GCM_SHA384, TlsCipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256);
		ContextSettings settings = ContextSettings.ForClient(protocol.IsStream ? ProtocolPeers.ToTls(options) : options);
		byte[][] importedKeys = [.. settings.ImportedPsks.Select(static psk => psk.Key)];

		// RFC 9257, Section 6: the main PSK SHOULD be deleted once the imported keys exist.
		// 1.2 PSK suites still use it as it is.
		await Assert.That(settings.PskKey is not null).IsEqualTo(kept);
		await Assert.That(string.Join(",", importedKeys.Select(Convert.ToHexStringLower))).IsEqualTo(string.Join(",", VectorsOf(protocol).Select(static vector => vector.Key)));
		settings.Release();
		await Assert.That(importedKeys).All(static key => key.All(static value => value is 0));
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ClientImporter_WithoutAPskOrWithAShortKey_IsRejected(bool shortKey)
	{
		DtlsClientOptions options = new() { UsePskImporter = true };
		if (shortKey)
		{
			// The importer serves 1.3 only, which never uses a key shorter than 128 bits (RFC 9257, Section 6).
			options = ImporterClientOptions(AllProtocols);
			options.PskKey = "8bytekey"u8.ToArray();
			options.AllowShortPskKey = true;
		}

		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.UsePskImporter));
	}

	[Test]
	public async Task ImporterContext_WithoutTheImporter_IsRejected()
	{
		DtlsClientOptions clientOptions = new() { PskIdentity = "device-1"u8.ToArray(), PskKey = PskKey, PskImporterContext = Context };
		DtlsServerOptions serverOptions = PskServerOptions();
		serverOptions.PskImporterContext = Context;

		ArgumentException? clientFailure = await Assert.That(() => DtlsConfiguration.CreateClient(clientOptions)).Throws<ArgumentException>();
		ArgumentException? serverFailure = await Assert.That(() => DtlsConfiguration.CreateServer(serverOptions)).Throws<ArgumentException>();
		await Assert.That(clientFailure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.PskImporterContext));
		await Assert.That(serverFailure?.ParamName).IsEqualTo(nameof(DtlsServerOptions.PskImporterContext));
	}

	[Test]
	public async Task ImportedIdentityLongerThanThePreSharedKeyExtensionTakes_IsRejected()
	{
		// RFC 9258, Section 5.1: the importer SHOULD reject an ImportedIdentity longer than 2^16-1 bytes.
		DtlsClientOptions options = ImporterClientOptions();
		options.PskImporterContext = new byte[ushort.MaxValue - 2 - 8 - 2 - 4 + 1];

		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateClient(options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsClientOptions.PskImporterContext));
		options.PskImporterContext = new byte[ushort.MaxValue - 2 - 8 - 2 - 4];
		using DtlsConfiguration longest = DtlsConfiguration.CreateClient(options);
	}

	[Test]
	public async Task ServerImporter_WithoutAResolver_IsRejected()
	{
		DtlsServerOptions options = ServerOptions();
		options.UsePskImporter = true;

		ArgumentException? failure = await Assert.That(() => DtlsConfiguration.CreateServer(options)).Throws<ArgumentException>();
		await Assert.That(failure?.ParamName).IsEqualTo(nameof(DtlsServerOptions.UsePskImporter));
	}

	private static string? Hex(ReadOnlyMemory<byte>? value)
	{
		return value is { } bytes ? Convert.ToHexStringLower(bytes.Span) : null;
	}

	/// <summary>The HkdfLabel of HKDF-Expand-Label (RFC 9846, Section 7.1), with the prefix already in <paramref name="label" />.</summary>
	private static byte[] HkdfLabel(int length, string label, byte[] context)
	{
		return [(byte)(length >> 8), (byte)length, (byte)label.Length, .. Encoding.ASCII.GetBytes(label), (byte)context.Length, .. context];
	}
}
