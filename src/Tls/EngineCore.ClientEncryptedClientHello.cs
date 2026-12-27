using CryptoBase.Hpke;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Engine;
using Tls.Protocol;
using Hpke = Tls.Crypto.Hpke;
using HpkeKem = Tls.Crypto.HpkeKem;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>The client side of Encrypted Client Hello (RFC 9849), including GREASE ECH.</summary>
	private sealed partial class ClientHandshake
	{
		/// <summary>Present for a real ECH offer, including after rejection.</summary>
		private EchOffer? _ech;

		/// <summary>The GREASE encrypted_client_hello that both ClientHellos carry (RFC 9849, Section 6.2.1), or null.</summary>
		private byte[]? _greaseEch;

		/// <summary>Distinguishes the plain ClientHello from the ECH inner and outer messages (RFC 9849, Section 6.1).</summary>
		private enum HelloKind
		{
			Plain,
			Inner,
			Outer
		}

		private enum EchStatus
		{
			Offered,
			Accepted,
			Rejected
		}

		/// <summary>Whether the server confirmed ECH, which makes the ClientHelloInner the ClientHello of the handshake.</summary>
		public bool EncryptedClientHelloAccepted => _ech is { Status: EchStatus.Accepted };

		public string? EncryptedClientHelloPublicName => _ech?.Config.PublicName;

		/// <summary>
		/// The name the server certificate must hold: the public_name once the server rejected ECH, since the client then authenticates the client-facing server (RFC 9849, Section 6.1.7); otherwise TargetHostName.
		/// </summary>
		//= 9849-6.1.6-1 9849-6.1.7-1
		public string? CertificateHostName => _ech is { Status: EchStatus.Rejected } ech ? ech.Config.PublicName : _context.TargetHostName;

		/// <summary>Pads Certificate flights after real and GREASE ECH alike, so padding does not tell them apart (RFC 9849, Section 6.1.3).</summary>
		public bool PadsSensitiveFlights => (_ech is not null || SendsGreaseEch) && Settings.EchPadding;

		/// <summary>GREASE ECH applies when it is enabled, the ClientHellos offer 1.3 and there is no ECHConfig (RFC 9849, Section 6.2.1).</summary>
		private bool SendsGreaseEch => Offered13 && _ech is null && Settings.EchGrease;

		/// <summary>After a rejection the handshake goes on with the ClientHelloOuter only to authenticate the server.</summary>
		//= 9849-6.1.7-3
		private bool EchRejected => _ech is { Status: EchStatus.Rejected };

		/// <summary>Sets up the HPKE context of the ECH offer (RFC 9849, Section 6.1).</summary>
		private void StartEncryptedClientHello()
		{
			if (Settings.EchConfig is not { } config || !Offered13)
			{
				return;
			}

			// enc, context = SetupBaseS(pkR, "tls ech" || 0x00 || ECHConfig).
			// The settings accept a config only with a valid public key.
			HpkeKem kem = config.Kem ?? throw new InvalidOperationException("The ECHConfig names a KEM that the library does not support.");
			HpkeSenderContext context = kem.SetupBaseSender(config.PublicKey, Settings.EchCipherSuite.Kdf, Settings.EchCipherSuite.Aead, config.HpkeInfo, out byte[] enc)
				?? throw new InvalidOperationException("The public key of the ECHConfig is not a valid key of its KEM.");
			_ech = new EchOffer(config, Settings.EchCipherSuite, context, enc);
			_ech.InnerTranscript.IsStream = Settings.IsStream;
		}

		/// <summary>
		/// Builds the ClientHelloInner and the ClientHelloOuter that carries it encrypted (RFC 9849, Sections 5.1 and 6.1.1).
		/// Null when either does not fit in a ClientHello or the payload does not fit in encrypted_client_hello.
		/// </summary>
		/// <remarks>
		/// The inner binders cover the ClientHelloInner under its own transcript and are computed only once both ClientHellos fit.
		/// A second ClientHelloOuter, after a HelloRetryRequest that accepted ECH, has an empty enc and reuses the HPKE context (Section 6.1.5).
		/// </remarks>
		//= 9180-5.2-3 9180-5.2-4 9849-5.1-1 9849-6.1-10 9849-6.1-11 9849-6.1.1-2 9849-6.1.5-1 9849-6.1.5-2 9849-10.4-1 9849-10.5-4
		private ClientHello? BuildEncryptedClientHello(EchOffer ech, byte[]? cookie13)
		{
			(List<ushort> outerSuites, List<Extension> outerExtensions) = BuildHelloContents(HelloKind.Outer, cookie13, []);
			byte[] enc = ech.HelloCount is 0 ? ech.Enc : [];
			if (BuildInnerHello(ech.InnerRandom, cookie13, outerExtensions, ech.Config.MaximumNameLength, enc.Length) is not { } inner)
			{
				return null;
			}

			// The extension first holds as many zeros as the sealed payload will be long (RFC 9849, Section 6.1.1).
			int index = outerExtensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.EncryptedClientHello);
			outerExtensions[index] = new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.Suite, ech.Config.ConfigId, enc, new byte[inner.PayloadLength]));
			ClientHello? hello = Assemble(_context.ClientRandom, outerSuites, outerExtensions, _offeredPsks.Count is 0 ? null : new Extension(ExtensionType.PreSharedKey, GreasePreSharedKey(ech)));
			if (hello is null)
			{
				return null;
			}

			// pre_shared_key goes last and uncompressed in both the ClientHelloInner and the EncodedClientHelloInner, so the same binders serve both.
			byte[] innerBody = inner.Hello.Encode();
			if (_offeredPsks.Count is not 0)
			{
				WriteBinders(innerBody, ech.InnerTranscript);
				Extension preSharedKey = new(ExtensionType.PreSharedKey, innerBody.AsSpan(innerBody.Length - inner.Hello.Extensions[^1].Data.Length).ToArray());
				inner.Hello.Extensions[^1] = preSharedKey;
				inner.Encoded.Extensions[^1] = preSharedKey;
			}

			// ClientHelloOuterAAD includes the zero-filled payload and any RFC 7685 padding extension (RFC 9849, Section 5.2).
			index = hello.Extensions.FindIndex(static extension => extension.Type is (ushort)ExtensionType.EncryptedClientHello);
			byte[] payload = Hpke.Seal(ech.Context, hello.Encode(), [.. inner.Encoded.Encode(), .. new byte[inner.PaddingLength]]);
			hello.Extensions[index] = new Extension(ExtensionType.EncryptedClientHello, EchClientHello.EncodeOuter(ech.Suite, ech.Config.ConfigId, enc, payload));
			++ech.HelloCount;
			ech.Inner = inner.Hello;
			ech.InnerBody = innerBody;
			ech.OuterExtension = hello.Extensions[index].Data;
			return hello;
		}

		/// <summary>
		/// Builds the ClientHelloInner that ECH seals, or that GREASE ECH stands for, and sizes its payload (RFC 9849, Sections 5.1, 6.1.3 and 6.2.1).
		/// Null when it does not fit.
		/// </summary>
		/// <remarks>
		/// Repeated extensions form one contiguous run for ech_outer_extensions, before any pre_shared_key.
		/// pre_shared_key stays last and is never compressed; its zero binders already have their final length.
		/// Real and GREASE ECH use the same payload sizing rules (RFC 9849, Section 6.2.1).
		/// Both extension lists must fit their 16-bit length fields, and the padded ciphertext and outer header must fit in 65535 bytes.
		/// If the first ClientHello exceeds a size limit and includes a ticket, the caller retries without the ticket.
		/// </remarks>
		/// <param name="random">The ClientHelloInner random; GREASE ECH, which only measures, passes zeros.</param>
		/// <param name="cookie13">The cookie of a HelloRetryRequest to echo; null for none.</param>
		/// <param name="outerExtensions">The extensions of the carrying ClientHello, which repeated extensions reference.</param>
		/// <param name="maximumNameLength">The ECHConfig maximum_name_length; zero for GREASE ECH.</param>
		/// <param name="encLength">The length of the enc beside the payload.</param>
		//= 9849-5-1 9849-6.1-6
		private InnerHello? BuildInnerHello(byte[] random, byte[]? cookie13, List<Extension> outerExtensions, int maximumNameLength, int encLength)
		{
			(List<ushort> suites, List<Extension> extensions) = BuildHelloContents(HelloKind.Inner, cookie13, EchClientHello.InnerExtension);
			(List<Extension> own, List<Extension> repeated) = SplitInnerExtensions(extensions, outerExtensions);
			if (Assemble(random, suites, [.. own, .. repeated], BuildPreSharedKey()) is not { } inner)
			{
				return null;
			}

			// ech_outer_extensions can be longer than what it replaces (e.g. a single empty extension), so its list is checked too.
			ClientHello encoded = EncryptedClientHello.CompressInner(inner, own.Count, repeated.Count);
			if (Extension.GetListSize(encoded.Extensions) > ushort.MaxValue)
			{
				return null;
			}

			int protocolsPadding = ApplicationProtocolsPadding(own);
			int? nameLength = Extension.Find(inner.Extensions, ExtensionType.ServerName) is not null ? _context.TargetHostName?.Length : null;
			InnerHello hello = new(inner, encoded, protocolsPadding + EncryptedClientHello.GetPaddingLength(encoded.EncodedLength + protocolsPadding, nameLength, maximumNameLength));
			// opaque payload<1..2^16-1>, inside extension data of at most 2^16-1 bytes.
			return EchClientHello.GetOuterHeaderSize(encLength) + hello.PayloadLength <= ushort.MaxValue ? hello : null;
		}

		/// <summary>
		/// The second ClientHello after a HelloRetryRequest that rejected ECH: the ClientHelloOuter updated per RFC 9846, Section 4.2.2, with the first encrypted_client_hello, as nothing is encrypted again, and its GREASE pre_shared_key updated as a real one would be.
		/// </summary>
		//= 9849-6.1.2-1
		private ClientHello? BuildRejectedClientHello(EchOffer ech, byte[]? cookie13)
		{
			(List<ushort> suites, List<Extension> extensions) = BuildHelloContents(HelloKind.Outer, cookie13, ech.OuterExtension);
			return Assemble(_context.ClientRandom, suites, extensions, _offeredPsks.Count is 0 ? null : new Extension(ExtensionType.PreSharedKey, GreasePreSharedKey(ech)));
		}

		/// <summary>
		/// A GREASE pre_shared_key for the ClientHelloOuter (RFC 9849, Section 6.1.2): per inner PSK, a random identity and binder of the same lengths and a random obfuscated_ticket_age, so the ClientHelloOuter reveals no PSK.
		/// </summary>
		/// <remarks>
		/// A second ClientHelloOuter changes the extension as a second ClientHello changes a real one (RFC 9846, Section 4.2.2), or an observer could tell it is fake.
		/// It keeps the identities of the PSKs still offered, advances the ages by the elapsed milliseconds, and draws new binders.
		/// </remarks>
		//= 9849-6.1-14 9849-6.1-15 9849-6.1.2-1 9849-10.5-3
		private byte[] GreasePreSharedKey(EchOffer ech)
		{
			DateTimeOffset now = _session.TimeProvider.GetUtcNow();
			ech.GreaseTime ??= now;
			uint elapsed = unchecked((uint)(long)(now - ech.GreaseTime.Value).TotalMilliseconds);
			BufferWriter writer = new(64);
			int identities = writer.BeginVector(2);
			foreach (OfferedPsk psk in _offeredPsks)
			{
				if (!ech.GreaseIdentities.TryGetValue(psk, out byte[]? identity))
				{
					// The identity, then the obfuscated_ticket_age it starts from.
					identity = RandomNumberGenerator.GetBytes(psk.Identity.Length + sizeof(uint));
					ech.GreaseIdentities.Add(psk, identity);
				}

				writer.WriteVector16(identity.AsSpan(0, psk.Identity.Length));
				writer.WriteUInt32(unchecked(BinaryPrimitives.ReadUInt32BigEndian(identity.AsSpan(psk.Identity.Length)) + elapsed));
			}

			writer.EndVector(identities, 2);
			int binders = writer.BeginVector(2);
			foreach (OfferedPsk psk in _offeredPsks)
			{
				writer.WriteVector8(RandomNumberGenerator.GetBytes(HashFunctions.GetLength(psk.Hash)));
			}

			writer.EndVector(binders, 2);
			return writer.ToArray();
		}

		/// <summary>
		/// A GREASE encrypted_client_hello (RFC 9849, Section 6.2.1): random config_id, HKDF-SHA256 with a random supported AEAD, a fresh X25519 enc, and a random payload as long as a real one would be for a config with maximum_name_length zero.
		/// Null when the ClientHelloInner does not fit.
		/// </summary>
		/// <remarks>
		/// Always X25519, the mandatory KEM (RFC 9849, Section 9), as another KEM's longer enc would stand out.
		/// </remarks>
		//= 9180-9.2.3-2 9849-6.2.1-1 9849-6.2.1-2
		private byte[]? CreateGreaseEch()
		{
			ReadOnlySpan<ushort> aeads = [Hpke.Aes128Gcm, Hpke.Aes256Gcm, Hpke.ChaCha20Poly1305];
			EchCipherSuite suite = new(Hpke.HkdfSha256, aeads[RandomNumberGenerator.GetInt32(aeads.Length)]);
			byte[] enc = HpkeKem.X25519.GeneratePublicKey();
			// The ClientHello that carries GREASE ECH; the ClientHelloInner references its extensions as it would a ClientHelloOuter's.
			(_, List<Extension> outerExtensions) = BuildHelloContents(HelloKind.Plain, null, null);
			return BuildInnerHello(new byte[ClientHello.RandomLength], null, outerExtensions, 0, enc.Length) is { } inner
				? EchClientHello.EncodeOuter(suite, (byte)RandomNumberGenerator.GetInt32(256), enc, RandomNumberGenerator.GetBytes(inner.PayloadLength))
				: null;
		}

		/// <summary>
		/// The number of bytes added to the inner plaintext to conceal the ALPN list length, based on the configured longest list (RFC 9849, Section 6.1.3).
		/// The full size when the ClientHelloInner carries no ALPN of its own, as when ech_outer_extensions references the outer one.
		/// </summary>
		/// <param name="uncompressed">The extensions the ClientHelloInner carries itself.</param>
		//= 9849-6.1.3-1
		private int ApplicationProtocolsPadding(List<Extension> uncompressed)
		{
			int own = Extension.Find(uncompressed, ExtensionType.ApplicationLayerProtocolNegotiation) is { } protocols ? Extension.HeaderSize + protocols.Length : 0;
			return Math.Max(0, Settings.EchApplicationProtocolsPaddedSize - own);
		}

		/// <summary>
		/// Splits the inner extensions into those carried directly and those the ClientHelloOuter repeats, which ech_outer_extensions replaces (RFC 9849, Section 5.1).
		/// server_name and encrypted_client_hello are always carried directly (Section 6.1).
		/// So is trust_anchors, which the ClientHelloOuter leaves out; the ClientHello of GREASE ECH shows it, but its payload is to be as long as a real one (Section 6.2.1).
		/// </summary>
		/// <remarks>Both lists preserve the inner extension order, which matches the outer relative order for repeated extensions (RFC 9849, Section 5.1).</remarks>
		//= 9849-5.1-2 9849-5.1-3 9849-5.1-4 9849-6.1-5 9849-6.1-8 9849-6.1.5-3 9849-10.5-7 9849-10.5-8
		private static (List<Extension> Own, List<Extension> Repeated) SplitInnerExtensions(List<Extension> inner, List<Extension> outer)
		{
			List<Extension> own = [];
			List<Extension> repeated = [];
			foreach (Extension extension in inner)
			{
				bool same = extension.Type is not ((ushort)ExtensionType.ServerName or (ushort)ExtensionType.TrustAnchors or (ushort)ExtensionType.EncryptedClientHello)
					&& Extension.Find(outer, (ExtensionType)extension.Type) is { } data && data.AsSpan().SequenceEqual(extension.Data);
				(same ? repeated : own).Add(extension);
			}

			return (own, repeated);
		}

		/// <summary>
		/// Decides from a HelloRetryRequest whether the server accepted ECH (RFC 9849, Section 6.1.4): its encrypted_client_hello must hold hrr_accept_confirmation over the ClientHelloInner transcript (Section 7.2.1).
		/// A wrong length is decode_error; a missing or wrong value is a rejection.
		/// GREASE ECH only checks the length (Section 6.2.1).
		/// </summary>
		//= 9849-6.1.4-1 9849-6.2.1-4
		private void CheckHelloRetryRequestEch(HandshakeMessage message, CipherSuiteInfo suite)
		{
			(int offset, int length) = EncryptedClientHello.FindServerHelloExtension(message.Body, ExtensionType.EncryptedClientHello);
			if (offset >= 0 && length is not EchClientHello.ConfirmationLength)
			{
				throw AlertException.Decode("The encrypted_client_hello of the HelloRetryRequest does not have eight bytes.");
			}

			if (_ech is not { } ech)
			{
				return;
			}

			ech.InnerTranscript.ReplaceWithMessageHash(suite.Hash);
			bool accepted = false;
			if (offset >= 0)
			{
				byte[] zeroed = [.. message.Body];
				zeroed.AsSpan(offset, length).Clear();
				byte[] expected = EncryptedClientHello.HelloRetryRequestConfirmation(suite.Hash, ech.InnerRandom, ech.InnerTranscript, zeroed);
				accepted = CryptographicOperations.FixedTimeEquals(expected, message.Body.AsSpan(offset, length));
			}

			if (accepted)
			{
				ech.Status = EchStatus.Accepted;
				ech.InnerTranscript.Add(message);
			}
			else
			{
				RejectEch(ech);
			}
		}

		/// <summary>
		/// Decides from the ServerHello whether the server accepted ECH (RFC 9849, Section 6.1.4).
		/// A 1.2 ServerHello rejects it; a 1.3 one accepts it when the last eight bytes of its random hold accept_confirmation (Section 7.2).
		/// After a HelloRetryRequest that accepted ECH, a missing confirmation is illegal_parameter (Section 6.1.5).
		/// Acceptance makes the ClientHelloInner the ClientHello of the handshake.
		/// </summary>
		//= 9849-6.1.5-4
		private void CheckServerHelloEch(EchOffer ech, HandshakeMessage message, CipherSuiteInfo suite, bool dtls13)
		{
			if (ech.Status is EchStatus.Rejected)
			{
				return;
			}

			bool confirmed = false;
			if (dtls13)
			{
				byte[] expected = EncryptedClientHello.ServerHelloConfirmation(suite.Hash, ech.InnerRandom, ech.InnerTranscript, EncryptedClientHello.ZeroServerHelloConfirmation(message.Body));
				confirmed = EncryptedClientHello.HasServerHelloConfirmation(message.Body, expected);
			}

			if (!confirmed)
			{
				if (ech.Status is EchStatus.Accepted)
				{
					throw AlertException.IllegalParameter("The ServerHello does not confirm the Encrypted Client Hello that the HelloRetryRequest accepted.");
				}

				RejectEch(ech);
				return;
			}

			ech.Status = EchStatus.Accepted;
			_context.Transcript.CopyFrom(ech.InnerTranscript);
			_clientHello = ech.Inner;
			_offered12 = false;
			ech.ReleaseContext();
		}

		/// <summary>Takes the retry configs that only a server that rejected ECH sends in EncryptedExtensions (RFC 9849, Section 5).</summary>
		/// <remarks>
		/// After an accepted ECH this is unsupported_extension.
		/// Undecodable retry configs are decode_error (Section 6.1.6); after GREASE ECH they are checked and dropped (Section 6.2.1).
		/// </remarks>
		//= 9849-5-4 9849-6.1.6-4 9849-6.2.1-4 9849-6.2.1-5
		private void AcceptEncryptedExtensionsEch(byte[] data)
		{
			if (EncryptedClientHelloAccepted)
			{
				throw new AlertException(TlsAlertDescription.UnsupportedExtension, "The server sent retry configs although it accepted Encrypted Client Hello.");
			}

			byte[] retryConfigs = EchClientHello.ParseRetryConfigs(data);
			if (_ech is { } ech)
			{
				ech.RetryConfigs = retryConfigs;
			}
		}

		/// <summary>The ech_required abort after the server rejected ECH and authenticated for the public name (RFC 9849, Section 6.1.6).</summary>
		//= 9849-5-6 9849-6.1.6-2 9849-6.1.6-6 9849-6.1.7-6 9849-8.1.1-1
		private AlertException EncryptedClientHelloRejected()
		{
			byte[] retryConfigs = _ech?.RetryConfigs ?? [];
			string retry = retryConfigs.Length is 0 ? "it sent no retry configs this client supports, which disables ECH" : "connect again with its retry configs";
			return new AlertException(TlsAlertDescription.EchRequired, $"The server rejected Encrypted Client Hello and authenticated for the public name of the ECHConfig; {retry}.") { EncryptedClientHelloRetryConfigs = retryConfigs };
		}

		public bool HoldsEncryptedClientHelloContext => _ech is { HoldsContext: true };

		/// <summary>Retains the outer transcript and releases the HPKE context on ECH rejection.</summary>
		private static void RejectEch(EchOffer ech)
		{
			ech.Status = EchStatus.Rejected;
			ech.ReleaseContext();
		}

		/// <summary>A ClientHelloInner as ECH seals it.</summary>
		/// <param name="Hello">The ClientHelloInner.</param>
		/// <param name="Encoded">The EncodedClientHelloInner, with ech_outer_extensions, before padding.</param>
		/// <param name="PaddingLength">The zeros that pad the EncodedClientHelloInner (RFC 9849, Section 6.1.3).</param>
		private sealed record InnerHello(ClientHello Hello, ClientHello Encoded, int PaddingLength)
		{
			/// <summary>The EncodedClientHelloInner with its padding, plus the tag (RFC 9849, Section 6.1.1).</summary>
			public int PayloadLength => Encoded.EncodedLength + PaddingLength + Hpke.TagLength;
		}

		private sealed class EchOffer(EchConfig config, EchCipherSuite suite, HpkeSenderContext context, byte[] enc)
		{
			private HpkeSenderContext? _context = context;

			public EchConfig Config { get; } = config;

			public EchCipherSuite Suite { get; } = suite;

			/// <summary>Seals each ClientHelloInner with the next sequence number.</summary>
			public HpkeSenderContext Context => _context ?? throw new InvalidOperationException("The ECH context is released.");

			public bool HoldsContext => _context is not null;

			/// <summary>The encapsulated key from the first ClientHelloOuter, reused if the server rejects ECH in HelloRetryRequest.</summary>
			public byte[] Enc { get; } = enc;

			/// <summary>Generated independently of the ClientHelloOuter random (RFC 9849, Section 6.1).</summary>
			//= 9849-6.1-12
			public byte[] InnerRandom { get; } = RandomNumberGenerator.GetBytes(ClientHello.RandomLength);

			/// <summary>The ClientHelloInner transcript: the confirmations use it, and the handshake adopts it on acceptance.</summary>
			public Transcript InnerTranscript { get; } = new();

			public EchStatus Status { get; set; }

			public int HelloCount { get; set; }

			public ClientHello? Inner { get; set; }

			public byte[] InnerBody { get; set; } = [];

			/// <summary>The last encrypted_client_hello, which a second ClientHello after a rejection repeats.</summary>
			public byte[] OuterExtension { get; set; } = [];

			/// <summary>The random identity and first obfuscated_ticket_age standing in for each inner PSK.</summary>
			//= 9849-6.1.2-1
			public Dictionary<OfferedPsk, byte[]> GreaseIdentities { get; } = new(ReferenceEqualityComparer.Instance);

			/// <summary>When the first GREASE pre_shared_key was made; its ages advance from then.</summary>
			//= 9849-6.1.2-1
			public DateTimeOffset? GreaseTime { get; set; }

			public byte[] RetryConfigs { get; set; } = [];

			public bool HoldsHelloState => HoldsContext || Inner is not null || InnerBody.Length is not 0 || OuterExtension.Length is not 0 || GreaseIdentities.Count is not 0 || !InnerTranscript.IsEmpty;

			/// <summary>Erases the HPKE context once no ClientHelloInner is left to seal.</summary>
			public void ReleaseContext()
			{
				_context?.Dispose();
				_context = null;
			}

			/// <summary>Drops what only the ClientHellos and the server's answer need.
			/// The ECHConfig, verdict and retry configs stay for the API.</summary>
			public void ReleaseHelloState()
			{
				ReleaseContext();
				Inner = null;
				InnerBody = [];
				OuterExtension = [];
				GreaseIdentities.Clear();
				InnerTranscript.Clear();
			}
		}
	}
}
