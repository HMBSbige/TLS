using CryptoBase.X509;
using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Engine;

/// <summary>
/// The state the client and server handshakes share and post-handshake messages build on: negotiation results, transcript, key schedule secrets and the peer's credential.
/// </summary>
/// <remarks>It derives keys for the session to install, and takes the negotiated version as an argument because the session's record layer holds it.</remarks>
internal sealed class HandshakeContext(bool isServer) : IDisposable
{
	// 1.2.
	private byte[]? _masterSecret;

	/// <summary>The ECDHE shared secret, held while the keys wait for a pause to resolve.</summary>
	private byte[]? _sharedSecret12;

	// 1.3.
	private byte[]? _handshakeSecret;
	private byte[]? _clientHandshakeSecret;
	private byte[]? _serverHandshakeSecret;
	private byte[]? _clientApplicationSecret;
	private byte[]? _serverApplicationSecret;
	private byte[]? _exporterSecret;
	private byte[]? _masterSecret13;
	private byte[]? _resumptionMasterSecret;

	public bool IsServer { get; } = isServer;

	/// <summary>Whether this is TLS rather than DTLS, whose labels and records differ.</summary>
	public bool IsStream
	{
		get => Transcript.IsStream;
		init => Transcript.IsStream = value;
	}

	public Transcript Transcript { get; } = new();

	public CipherSuiteInfo? NegotiatedSuite { get; set; }

	public CipherSuiteInfo Suite => NegotiatedSuite ?? throw new InvalidOperationException("No cipher suite has been negotiated.");

	//= 9147-5.9-1
	public KeySchedule Schedule => new(Suite.Hash, IsStream);

	public SslApplicationProtocol ApplicationProtocol { get; set; }

	public DtlsSrtpProfile? SrtpProfile { get; set; }

	/// <summary>The group of the ephemeral key exchange, or null for a 1.2 plain PSK suite or 1.3 psk_ke.</summary>
	public TlsKeyExchangeGroup? KeyExchangeGroup { get; set; }

	/// <summary>Client: the SNI and validation name.
	/// Server: the SNI received.</summary>
	public string? TargetHostName { get; set; }

	public byte[] ClientRandom { get; set; } = [];

	public byte[] ServerRandom { get; set; } = [];

	/// <summary>
	/// Client: the configured identity.
	/// Server: the identity to resolve at NeedsPreSharedKey, then that of the external PSK taken, or of the original handshake in a resumed 1.2 session; empty without an external PSK.
	/// </summary>
	public byte[] PskIdentity { get; set; } = [];

	public bool PskAccepted { get; set; }

	/// <summary>Whether a ticket or session ID resumed the session, rather than a certificate or an external PSK authenticating it.</summary>
	public bool Resumed { get; set; }

	/// <summary>
	/// 1.2: whether the server lacks extended_master_secret, which leaves the master secret unbound to the handshake.
	/// Such a session exports no keying material and is not resumed (RFC 7627, Sections 5.3 and 5.4).
	/// </summary>
	public bool LegacyMasterSecret { get; set; }

	/// <summary>
	/// 1.3: whether an external PSK authenticates the session.
	/// No certificate of either side then joins it, during or after the handshake, nor in a session resumed from it (RFC 9846, Appendix F.1).
	/// </summary>
	public bool AuthenticatedByExternalPsk => PskAccepted && !Resumed;

	/// <summary>When the full handshake that the session descends from completed, in Unix milliseconds.</summary>
	public long AuthenticatedAt { get; set; }

	/// <summary>The original session's resumption deadline in Unix milliseconds, preserved by the server across resumptions.</summary>
	public long ResumableUntil { get; set; } = long.MaxValue;

	public bool LocalCertificateSent { get; set; }

	/// <summary>What the local Certificate carries: X.509 unless client_certificate_type or server_certificate_type negotiated a raw public key (RFC 7250).</summary>
	public TlsCertificateType LocalCertificateType { get; set; }

	/// <summary>The local certificate this endpoint authenticates with, once selected; null for a raw public key or none.</summary>
	public LocalIdentity? UsedIdentity { get; set; }

	/// <summary>The local raw public key (RFC 7250) this endpoint authenticates with, once selected; null for a certificate or none.</summary>
	public LocalRawPublicKey? UsedRawPublicKey { get; set; }

	/// <summary>
	/// What the peer's Certificate messages carry on this connection, post-handshake ones included: X.509 unless this handshake negotiated a raw public key (RFC 9846, Section 4.5.1).
	/// </summary>
	/// <remarks>
	/// A resumption negotiates no type: it sends no Certificate, and the server answers client_certificate_type only beside a CertificateRequest (RFC 7250, Section 4.2).
	/// Post-handshake Certificates on a resumed connection use X.509 regardless of the restored <see cref="PeerCredentialType" />.
	/// </remarks>
	public TlsCertificateType PeerCertificateType { get; set; }

	/// <summary>The credential type stored in the session and its tickets.</summary>
	public TlsCertificateType PeerCredentialType => PeerRawPublicKey is null ? TlsCertificateType.X509 : TlsCertificateType.RawPublicKey;

	/// <summary>The ephemeral private keys, disposed once the shared secret exists: one per key share of the client's ClientHello, or the 1.2 server's.</summary>
	public List<KeyShare> KeyShares { get; } = [];

	/// <summary>The peer's DER certificates in its order, the leaf first; entries that do not decode are left out.</summary>
	public IReadOnlyList<Certificate>? PeerCertificates { get; private set; }

	public CertificateKey? PeerKey { get; private set; }

	public SubjectPublicKeyInfo? PeerRawPublicKey { get; private set; }

	/// <summary>The 1.2 master secret, which tickets carry.</summary>
	public byte[]? MasterSecret12 => _masterSecret;

	public bool HoldsExporterSecret => _masterSecret is not null || _exporterSecret is not null || _masterSecret13 is not null;

	public byte[]? ClientHandshakeSecret => _clientHandshakeSecret;

	public byte[]? ServerHandshakeSecret => _serverHandshakeSecret;

	/// <summary>The current client application traffic secret, which KeyUpdate advances and post-handshake authentication derives its Finished key from.</summary>
	public byte[]? ClientApplicationSecret => _clientApplicationSecret;

	public byte[]? ServerApplicationSecret => _serverApplicationSecret;

	public byte[]? ResumptionMasterSecret => _resumptionMasterSecret;

	public void DisposeKeyShares()
	{
		foreach (KeyShare share in KeyShares)
		{
			share.Dispose();
		}

		KeyShares.Clear();
	}

	// ----- 1.2 -----

	/// <summary>
	/// Derives the master secret and returns the epoch 1 keys: the extended one over the session hash (RFC 7627, Section 4), or with <see cref="LegacyMasterSecret" /> the one over the randoms (RFC 5246, Section 8.1).
	/// </summary>
	//= 5246-8.1-C1 5487-2-1 7627-5.1-1 7627-5.2-6 7627-6.2-1 9325-3.5-4
	public (RecordProtection Write, RecordProtection Read) DeriveKeys12(byte[] preMasterSecret)
	{
		CipherSuiteInfo suite = Suite;
		_masterSecret = new byte[48];
		if (LegacyMasterSecret)
		{
			HashFunctions.Prf(suite.Hash, preMasterSecret, "master secret"u8, ClientRandom, ServerRandom, _masterSecret);
		}
		else
		{
			HashFunctions.Prf(suite.Hash, preMasterSecret, "extended master secret"u8, Transcript.Hash(suite.Hash, Versions.V12), [], _masterSecret);
		}

		CryptographicOperations.ZeroMemory(preMasterSecret);
		return CreateKeys12();
	}

	/// <summary>Takes ownership of the resumed session's master secret.</summary>
	public void ResumeMasterSecret12(byte[] masterSecret)
	{
		_masterSecret = masterSecret;
	}

	/// <summary>The epoch 1 keys expanded from the master secret and this handshake's randoms (RFC 5246, Section 6.3).</summary>
	//= 5246-6.1-2 5246-6.2.3.3-2 5487-2-1 6347-4.1-1 6347-4.1-9
	public (RecordProtection Write, RecordProtection Read) CreateKeys12()
	{
		CipherSuiteInfo suite = Suite;
		int keyLength = suite.KeyLength;
		int ivLength = suite.FixedIvLength;
		byte[] keyBlock = new byte[2 * (keyLength + ivLength)];
		HashFunctions.Prf(suite.Hash, _masterSecret ?? throw new InvalidOperationException(), "key expansion"u8, ServerRandom, ClientRandom, keyBlock);
		try
		{
			ReadOnlySpan<byte> block = keyBlock;
			RecordProtection client = RecordProtection.Create(suite, 1, block.Slice(0, keyLength), block.Slice(2 * keyLength, ivLength), [], IsStream);
			RecordProtection server = RecordProtection.Create(suite, 1, block.Slice(keyLength, keyLength), block.Slice(2 * keyLength + ivLength, ivLength), [], IsStream);
			return IsServer ? (server, client) : (client, server);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(keyBlock);
		}
	}

	//= 5246-7.4.9-2 5246-7.4.9-5 5487-2-1
	public byte[] VerifyData12(bool client)
	{
		CipherSuiteInfo suite = Suite;
		byte[] verifyData = new byte[12];
		HashFunctions.Prf(suite.Hash, _masterSecret ?? throw new InvalidOperationException(), client ? "client finished"u8 : "server finished"u8, Transcript.Hash(suite.Hash, Versions.V12), [], verifyData);
		return verifyData;
	}

	/// <summary>Retains the ECDHE secret until the PSK or client flight is available.</summary>
	public void HoldSharedSecret12(byte[] sharedSecret)
	{
		_sharedSecret12 = sharedSecret;
	}

	/// <summary>Hands over the shared secret kept by <see cref="HoldSharedSecret12" />; the caller clears it.</summary>
	public byte[] TakeSharedSecret12()
	{
		byte[] sharedSecret = _sharedSecret12 ?? throw new InvalidOperationException();
		_sharedSecret12 = null;
		return sharedSecret;
	}

	/// <summary>RFC 4279, Section 2: the plain PSK premaster secret puts as many zero bytes as the PSK has where the shared secret would go.</summary>
	public static byte[] PskOnlyPreMasterSecret(ReadOnlySpan<byte> psk)
	{
		return PskPreMasterSecret(new byte[psk.Length], psk);
	}

	/// <summary>RFC 5489: the ECDHE_PSK premaster secret is the length-prefixed shared secret followed by the length-prefixed PSK.</summary>
	/// <remarks>Written straight into the array that <see cref="DeriveKeys12" /> clears, so that no other copy of the PSK is left behind.</remarks>
	//= 5489-2-1
	public static byte[] PskPreMasterSecret(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> psk)
	{
		byte[] secret = new byte[2 + sharedSecret.Length + 2 + psk.Length];
		Span<byte> rest = secret;
		BinaryPrimitives.WriteUInt16BigEndian(rest, (ushort)sharedSecret.Length);
		sharedSecret.CopyTo(rest.Slice(2));
		rest = rest.Slice(2 + sharedSecret.Length);
		BinaryPrimitives.WriteUInt16BigEndian(rest, (ushort)psk.Length);
		psk.CopyTo(rest.Slice(2));
		return secret;
	}

	/// <summary>RFC 5705, Section 4: the exporter of 1.2, over the master secret and the randoms.</summary>
	//= 5705-4-4 5705-5-1
	public void Export12(ReadOnlySpan<byte> label, byte[]? context, Span<byte> destination)
	{
		byte[] seed = context is null ? [.. ClientRandom, .. ServerRandom] : [.. ClientRandom, .. ServerRandom, (byte)(context.Length >> 8), (byte)context.Length, .. context];
		HashFunctions.Prf(Suite.Hash, _masterSecret ?? throw new InvalidOperationException(), label, seed, [], destination);
	}

	// ----- 1.3 -----

	/// <summary>Derives the handshake traffic secrets from the transcript through the ServerHello and returns the epoch 2 keys.</summary>
	//= 9846-7.1-1 9846-A.1-1
	public (RecordProtection Write, RecordProtection Read) DeriveHandshakeKeys13(byte[] sharedSecret, byte[]? psk)
	{
		KeySchedule schedule = Schedule;
		byte[] early = schedule.EarlySecret(psk ?? []);
		_handshakeSecret = schedule.HandshakeSecret(early, sharedSecret);
		CryptographicOperations.ZeroMemory(early);
		CryptographicOperations.ZeroMemory(sharedSecret);
		byte[] helloHash = Transcript.Hash(schedule.Hash, Versions.V13);
		_clientHandshakeSecret = schedule.DeriveSecret(_handshakeSecret, "c hs traffic", helloHash);
		_serverHandshakeSecret = schedule.DeriveSecret(_handshakeSecret, "s hs traffic", helloHash);
		return IsServer ? (CreateKeys13(2, _serverHandshakeSecret), CreateKeys13(2, _clientHandshakeSecret)) : (CreateKeys13(2, _clientHandshakeSecret), CreateKeys13(2, _serverHandshakeSecret));
	}

	/// <summary>Derives the application traffic and exporter secrets from the transcript through the server Finished.</summary>
	//= 9846-7.1-1 9846-F.1.4-1
	public void DeriveApplicationSecrets13()
	{
		KeySchedule schedule = Schedule;
		byte[] master = schedule.MasterSecret(_handshakeSecret ?? throw new InvalidOperationException());
		// RFC 9846, Section 7.1: a secret is erased once everything has been derived from it.
		Zero(ref _handshakeSecret);
		byte[] hash = Transcript.Hash(schedule.Hash, Versions.V13);
		_clientApplicationSecret = schedule.DeriveSecret(master, "c ap traffic", hash);
		_serverApplicationSecret = schedule.DeriveSecret(master, "s ap traffic", hash);
		_exporterSecret = schedule.DeriveSecret(master, "exp master", hash);
		// Kept until the client Finished for the resumption master secret.
		_masterSecret13 = master;
	}

	/// <summary>Derives resumption_master_secret from the transcript through the client Finished when <paramref name="wanted" />, then erases the master secret.</summary>
	//= 9846-7.1-1 9846-C.4-3 9849-6.1.7-7
	public void DeriveResumptionSecret13(bool wanted)
	{
		if (wanted && _masterSecret13 is { } master)
		{
			KeySchedule schedule = Schedule;
			_resumptionMasterSecret = schedule.DeriveSecret(master, "res master", Transcript.Hash(schedule.Hash, Versions.V13));
		}

		Zero(ref _masterSecret13);
	}

	/// <summary>Hands the resumption master secret to the caller, who must clear it on every path, as <see cref="ClearSecrets" /> no longer reaches it.</summary>
	public byte[]? TakeResumptionMasterSecret()
	{
		byte[]? resumptionMaster = _resumptionMasterSecret;
		_resumptionMasterSecret = null;
		return resumptionMaster;
	}

	//= 9846-5.3-1
	public RecordProtection CreateKeys13(ulong epoch, byte[]? trafficSecret)
	{
		(byte[] key, byte[] iv, byte[]? recordNumberKey) = Schedule.TrafficKeys(trafficSecret ?? throw new InvalidOperationException(), Suite.KeyLength);
		try
		{
			return RecordProtection.Create(Suite, epoch, key, iv, recordNumberKey, IsStream);
		}
		finally
		{
			CryptographicOperations.ZeroMemory(key);
			CryptographicOperations.ZeroMemory(iv);
			CryptographicOperations.ZeroMemory(recordNumberKey);
		}
	}

	/// <summary>Replaces the peer's application traffic secret with the next one (RFC 9846, Section 7.2) and returns it.</summary>
	public byte[] UpdatePeerApplicationSecret()
	{
		return UpdateApplicationSecret(ref IsServer ? ref _clientApplicationSecret : ref _serverApplicationSecret);
	}

	/// <summary>Replaces our application traffic secret with the next one (RFC 9846, Section 7.2) and returns it.</summary>
	public byte[] UpdateOwnApplicationSecret()
	{
		return UpdateApplicationSecret(ref IsServer ? ref _serverApplicationSecret : ref _clientApplicationSecret);
	}

	//= 9846-7.2-1
	private byte[] UpdateApplicationSecret(ref byte[]? secret)
	{
		byte[] previousSecret = secret ?? throw new InvalidOperationException();
		secret = Schedule.NextTrafficSecret(previousSecret);
		// RFC 9846, Section 7.2: the previous secret goes once the next one is derived.
		CryptographicOperations.ZeroMemory(previousSecret);
		return secret;
	}

	/// <summary>
	/// The 1.3 Finished MAC (RFC 9846, Section 4.5.3), under the finished_key of <paramref name="baseKey" />.
	/// <paramref name="transcript" /> is the handshake so far by default; a post-handshake authentication passes its own.
	/// </summary>
	//= 9846-4.5.3-1
	public byte[] Finished13(byte[]? baseKey, Transcript? transcript = null)
	{
		return Schedule.FinishedMac(baseKey ?? throw new InvalidOperationException(), (transcript ?? Transcript).Hash(Schedule.Hash, Versions.V13));
	}

	/// <summary>
	/// The content signed by a 1.3 CertificateVerify (RFC 9846, Section 4.5.2).
	/// <paramref name="transcript" /> is the handshake so far by default; a post-handshake authentication passes its own.
	/// </summary>
	public byte[] CertificateVerifyContent13(bool server, Transcript? transcript = null)
	{
		KeySchedule schedule = Schedule;
		ReadOnlySpan<byte> context = server ? "TLS 1.3, server CertificateVerify"u8 : "TLS 1.3, client CertificateVerify"u8;
		byte[] content = new byte[64 + context.Length + 1 + schedule.HashLength];
		content.AsSpan(0, 64).Fill(0x20);
		context.CopyTo(content.AsSpan(64));
		HashFunctions.Hash(schedule.Hash, (transcript ?? Transcript).GetBytes(Versions.V13), content.AsSpan(64 + context.Length + 1));
		return content;
	}

	/// <summary>RFC 9846, Section 7.5: the exporter of 1.3, over the exporter secret.</summary>
	//= 9846-7.5-1
	public void Export13(ReadOnlySpan<byte> label, byte[]? context, Span<byte> destination)
	{
		Schedule.Export(_exporterSecret ?? throw new InvalidOperationException(), label, context ?? [], destination);
	}

	/// <summary>The ClientHello as hashed for binders: its header and body up to the binders list.</summary>
	public static byte[] TruncateClientHello(byte[] body, int bindersSize)
	{
		return [(byte)HandshakeType.ClientHello, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body.AsSpan(0, body.Length - bindersSize)];
	}

	/// <summary>
	/// A PSK binder over the transcript and <paramref name="partialHello" />, the truncated ClientHello (RFC 9846, Section 4.3.11.2).
	/// <paramref name="transcript" /> is the handshake before the ClientHello, when it is not <see cref="Transcript" />, as for a ClientHelloInner (RFC 9849, Section 6.1).
	/// </summary>
	//= 9846-7.1-1
	public byte[] ComputeBinder(ReadOnlySpan<byte> psk, HashKind hash, PskKind kind, ReadOnlySpan<byte> partialHello, Transcript? transcript = null)
	{
		KeySchedule schedule = new(hash, IsStream);
		byte[] early = schedule.EarlySecret(psk);
		byte[] binderKey = schedule.BinderKey(early, kind);
		try
		{
			return schedule.FinishedMac(binderKey, (transcript ?? Transcript).HashWith(hash, partialHello));
		}
		finally
		{
			CryptographicOperations.ZeroMemory(early);
			CryptographicOperations.ZeroMemory(binderKey);
		}
	}

	// ----- Both versions -----

	/// <summary>Checks the peer's Finished in constant time.</summary>
	//= 5246-7.4.9-1 9846-4.5.3-1 9846-4.5.3-2
	public void VerifyFinished(byte[] expected, ReadOnlySpan<byte> received)
	{
		if (!CryptographicOperations.FixedTimeEquals(expected, received))
		{
			throw AlertException.DecryptError(IsServer ? "Client Finished verification failed." : "Server Finished verification failed.");
		}
	}

	public void AcceptFinished(byte[] expected, HandshakeMessage message)
	{
		VerifyFinished(expected, message.Body);
		Transcript.Add(message);
	}

	/// <summary>Erases what only the handshake needed once it completes; the transcript stays only for a post-handshake authentication to extend.</summary>
	//= 9846-4.3.8-12 9846-7.1-1
	public void CompleteHandshake(TimeProvider timeProvider, bool keepTranscript)
	{
		if (!Resumed)
		{
			AuthenticatedAt = timeProvider.GetUtcNow().ToUnixTimeMilliseconds();
		}

		DisposeKeyShares();
		// Both Finished messages are done, and the epoch 2 keys exist apart from their secrets (RFC 9846, Section 7.1).
		Zero(ref _clientHandshakeSecret);
		Zero(ref _serverHandshakeSecret);
		if (keepTranscript)
		{
			Transcript.ReleaseEncodings();
		}
		else
		{
			Transcript.Clear();
		}
	}

	/// <summary>
	/// Erases the exporter's secrets, after the handshake, once the application exports no more (RFC 9846, Appendix F.1.4: "they SHOULD be erased as soon as possible").
	/// </summary>
	/// <remarks>
	/// Under TLS 1.2 that is the master secret (RFC 5705, Section 4), which nothing else needs by then.
	/// Finished and the record keys are computed, a received ticket is cached with its own copy, an issued ticket is sealed during the handshake (RFC 5077, Section 3.3), and renegotiation is refused.
	/// Under TLS 1.3 it is exporter_secret, and the master secret if still held; the resumption master secret is no exporter secret and stays.
	/// </remarks>
	//= 9846-F.1.4-1 9846-F.1.4-2
	public void EraseExporterSecrets()
	{
		Zero(ref _masterSecret);
		Zero(ref _exporterSecret);
		Zero(ref _masterSecret13);
	}

	/// <summary>Erases every secret and the ephemeral private keys, as when the session fails or is disposed.</summary>
	//= 9846-6-4
	public void ClearSecrets()
	{
		DisposeKeyShares();
		Zero(ref _masterSecret);
		Zero(ref _sharedSecret12);
		Zero(ref _handshakeSecret);
		Zero(ref _clientHandshakeSecret);
		Zero(ref _serverHandshakeSecret);
		Zero(ref _clientApplicationSecret);
		Zero(ref _serverApplicationSecret);
		Zero(ref _exporterSecret);
		Zero(ref _masterSecret13);
		Zero(ref _resumptionMasterSecret);
	}

	public static void Zero(ref byte[]? secret)
	{
		if (secret is { } value)
		{
			CryptographicOperations.ZeroMemory(value);
		}

		secret = null;
	}

	// ----- Certificates and signatures -----

	/// <summary>Loads the entries of the peer's Certificate as <see cref="PeerCertificateType" /> says: a chain, or a raw public key.</summary>
	public void LoadPeerCredential(List<byte[]> entries)
	{
		TakePeerCredential(ReadPeerCredential(entries));
	}

	/// <summary>
	/// Reads the peer's Certificate entries as <see cref="PeerCertificateType" /> says, with the checks of <see cref="LoadChain" /> or <see cref="LoadRawPublicKey" />, without adopting them; <see cref="TakePeerCredential" /> does.
	/// </summary>
	/// <returns>The credential, whose key the caller takes or disposes.</returns>
	public PeerCredential ReadPeerCredential(List<byte[]> entries)
	{
		if (PeerCertificateType is TlsCertificateType.RawPublicKey)
		{
			(SubjectPublicKeyInfo rawPublicKey, CertificateKey rawKey) = LoadRawPublicKey(entries);
			return new PeerCredential(null, rawPublicKey, rawKey);
		}

		(IReadOnlyList<Certificate> certificates, CertificateKey key) = LoadChain(entries);
		return new PeerCredential(certificates, null, key);
	}

	public void TakePeerCredential(PeerCredential credential)
	{
		(PeerCertificates, PeerRawPublicKey, PeerKey) = credential;
	}

	/// <summary>Restores the credential of a resumed session, which its original handshake validated.</summary>
	/// <remarks>
	/// It leaves <see cref="PeerCertificateType" /> as this connection negotiated it, since the restored type (<see cref="PeerCredentialType" />) does not apply to post-handshake Certificates.
	/// </remarks>
	/// <param name="type">The credential type the session recorded.</param>
	/// <param name="entries">The DER entries that <see cref="GetPeerCredentialBytes" /> gave: the chain, or the raw public key.</param>
	public void RestorePeerCredential(TlsCertificateType type, byte[][] entries)
	{
		if (type is TlsCertificateType.RawPublicKey && entries is [var subjectPublicKeyInfo])
		{
			PeerRawPublicKey = SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo);
		}
		else if (entries.Length is not 0)
		{
			PeerCertificates = DecodeTolerantly(entries).AsReadOnly();
		}
	}

	/// <summary>The DER entries of the peer's credential, which the tickets of a client keep: the chain, or the raw public key.</summary>
	public byte[][] GetPeerCredentialBytes()
	{
		return PeerRawPublicKey is { } rawPublicKey ? [rawPublicKey.Encoded.ToArray()] : PeerCertificates is { } certificates ? [.. certificates.Select(static certificate => certificate.Encoded.ToArray())] : [];
	}

	/// <summary>The DER of the peer's leaf certificate or raw public key, which a server's session state keeps; empty for none.</summary>
	public byte[] GetPeerLeafBytes()
	{
		return PeerRawPublicKey is { } rawPublicKey ? rawPublicKey.Encoded.ToArray() : PeerCertificates is [var leaf, ..] ? leaf.Encoded.ToArray() : [];
	}

	/// <summary>Replaces the peer's certificates or raw public key with those a post-handshake authentication received, including none.</summary>
	public void ReplacePeerCredential(IReadOnlyList<Certificate>? certificates, SubjectPublicKeyInfo? rawPublicKey, CertificateKey? key)
	{
		PeerKey?.Dispose();
		PeerCertificates = certificates;
		PeerRawPublicKey = rawPublicKey;
		PeerKey = key;
	}

	/// <summary>Verifies a peer's handshake <paramref name="signature" /> over <paramref name="content" /> in the negotiated version.</summary>
	/// <remarks>
	/// <paramref name="offered" /> holds the schemes this side listed for the signature: the ClientHello's signature_algorithms, or the CertificateRequest's.
	/// <paramref name="peerKey" /> is the key to verify with; null selects <see cref="PeerKey" />.
	/// </remarks>
	public void VerifyPeerSignature(SignedData signature, ReadOnlySpan<byte> content, Versions protocol, IReadOnlyList<ushort> offered, CertificateKey? peerKey = null)
	{
		VerifySignature(peerKey ?? PeerKey ?? throw new InvalidOperationException(), signature, content, protocol, offered);
	}

	/// <summary>
	/// Loads a peer's chain.
	/// The leaf must be X.509 version 3 with a key that may sign: ECDSA on P-256, P-384 or P-521, SM2, Ed25519, Ed448, or RSA of either kind with at least 2048 bits.
	/// </summary>
	/// <remarks>
	/// <para>
	/// RFC 9846, Section 4.5.1: each entry holds a DER certificate.
	/// Platforms accept various non-DER encodings inconsistently, so the leaf, whose key, key usage and names both the library and the validator read, must be DER.
	/// A later non-DER certificate is dropped as extraneous (Section 4.5.1), so the validator never sees it.
	/// </para>
	/// <para>
	/// Whatever validation decides, no kept certificate may be signed with MD5 unless self-signed, or hold a key that takes unbounded time to verify.
	/// </para>
	/// </remarks>
	/// <returns>The certificates for the validator and the application, the leaf first, and the key of the leaf.</returns>
	//= 5246-7.4.2-7 5246-7.4.6-5 7925-4.4.4-2 7925-6-2 7925-6-3 8422-5.3-1 9325-4.5-3 9325-4.5-5 9846-4.5.1-12 9846-4.5.1-13 9846-4.5.1.2-1
	//= 9846-4.5.1.2-3 9846-4.5.1.2-14 9846-4.5.1.3-4 9846-C.2-1 10015-2-6
	public static (IReadOnlyList<Certificate> Certificates, CertificateKey Key) LoadChain(List<byte[]> chain)
	{
		Certificate leaf;
		try
		{
			leaf = Certificate.Decode(chain[0]);
		}
		catch (ArgumentException exception)
		{
			throw AlertException.BadCertificate($"The peer certificate is not DER: {exception.Message}");
		}

		List<Certificate> certificates = DecodeTolerantly(chain, 1);
		certificates.Insert(0, leaf);
		foreach (Certificate certificate in certificates)
		{
			// RFC 9846, Section 4.5.1.3: a certificate whose signature would be validated with MD5 MUST abort the handshake with bad_certificate, before any validator can accept it.
			// A self-signed certificate begins a path, so its signature is not validated (RFC 9846, Sections 4.3.3 and 4.5.1.3): an MD2 or MD5 root is left to the validator.
			// Self-signedness is judged from the names and key identifiers.
			// The path the validator reports is held to the policy separately (CertificateValidation.CheckPath).
			if (CertificateAlgorithmPolicy.GetSignatureStrength(certificate.SignatureAlgorithm) is CertificateSignatureStrength.Forbidden && !CertificateSignatures.IsSelfIssuedWithItsOwnKey(certificate))
			{
				throw AlertException.BadCertificate("A peer certificate is signed with MD2, MD4, MD5 or SHA-0, or with RSASSA-PSS or ecdsa-with-Specified parameters that are absent or do not decode.");
			}

			if (!CertificateAlgorithmPolicy.IsWithinVerificationBounds(certificate.PublicKeyInfo))
			{
				throw AlertException.BadCertificate(OutOfVerificationBounds("A peer certificate holds"));
			}
		}

		// RFC 9846, Section 4.5.1.2 and RFC 5246, Sections 7.4.2 and 7.4.6: no other type was negotiated, so it must be X.509v3.
		// unsupported_certificate is also the default alert for a chain the receiver cannot use (RFC 9846, Section 4.5.1.2).
		if (leaf.Version is not 3)
		{
			throw AlertException.UnsupportedCertificate($"The peer certificate is X.509 version {leaf.Version}, not 3.");
		}

		CertificateKey key;
		try
		{
			key = CertificateKey.FromPeerCertificate(leaf) ?? throw AlertException.UnsupportedCertificate("The peer certificate must hold an ECDSA key on P-256, P-384 or P-521, an SM2, Ed25519 or Ed448 key, or an RSA key, that may sign.");
		}
		catch (CryptographicException exception)
		{
			throw AlertException.BadCertificate($"Malformed peer certificate: {exception.Message}");
		}

		// The library applies the 2048-bit minimum for RSA server certificates in RFC 9325, Section 4.5 to client RSA certificates as well.
		// A weak key is bad_certificate, as an MD5 or SHA-1 signature is (RFC 9846, Section 4.5.1.3); insufficient_security is for a failed negotiation, and the key is not negotiated.
		if (key.RsaKeySize is int bits and < CertificateKey.MinRsaKeySize)
		{
			key.Dispose();
			throw AlertException.BadCertificate($"The peer certificate's RSA key has {bits} bits; at least {CertificateKey.MinRsaKeySize} are required.");
		}

		return (certificates.AsReadOnly(), key);
	}

	/// <summary>Loads a peer's raw public key (RFC 7250), which must be a key a certificate may hold (see <see cref="LoadChain" />).</summary>
	/// <param name="entries">The Certificate's entries; a raw public key has one (RFC 9846, Section 4.5.1).</param>
	/// <remarks>
	/// The SubjectPublicKeyInfo MUST be DER (RFC 7250, Section 3).
	/// SubjectPublicKeyInfo.Decode takes DER only, and one that fails to decode or has trailing bytes is decode_error.
	/// The other alerts match those for a certificate.
	/// </remarks>
	//= 7250-C10 7250-3-1 7925-6-3 9846-4.5.1-14
	public static (SubjectPublicKeyInfo RawPublicKey, CertificateKey Key) LoadRawPublicKey(List<byte[]> entries)
	{
		// RFC 9846, Section 4.5.1: "the certificate_list MUST contain no more than one CertificateEntry"; more is illegal_parameter.
		if (entries.Count > 1)
		{
			throw AlertException.IllegalParameter("A raw public key Certificate holds more than one entry.");
		}

		byte[] subjectPublicKeyInfo = entries is [var only] ? only : throw new InvalidOperationException();
		SubjectPublicKeyInfo decoded;
		try
		{
			decoded = SubjectPublicKeyInfo.Decode(subjectPublicKeyInfo);
		}
		catch (ArgumentException exception)
		{
			throw AlertException.Decode($"The raw public key does not decode: {exception.Message}");
		}

		if (!CertificateAlgorithmPolicy.IsWithinVerificationBounds(decoded))
		{
			throw AlertException.BadCertificate(OutOfVerificationBounds("The raw public key is"));
		}

		CertificateKey key;
		try
		{
			key = CertificateKey.FromSubjectPublicKeyInfo(decoded) ?? throw AlertException.UnsupportedCertificate("The raw public key must be an ECDSA key on P-256, P-384 or P-521, an SM2, Ed25519 or Ed448 key, or an RSA key.");
		}
		catch (CryptographicException exception)
		{
			throw AlertException.BadCertificate($"Invalid raw public key: {exception.Message}");
		}

		if (key.RsaKeySize is int bits and < CertificateKey.MinRsaKeySize)
		{
			key.Dispose();
			throw AlertException.BadCertificate($"The raw public key is an RSA key of {bits} bits; at least {CertificateKey.MinRsaKeySize} are required.");
		}

		return (decoded, key);
	}

	/// <summary>Why a key fails the RSA bounds of <see cref="CertificateAlgorithmPolicy.IsWithinVerificationBounds" />, after <paramref name="subject" />, such as "A peer certificate holds".</summary>
	private static string OutOfVerificationBounds(string subject)
	{
		return $"{subject} an RSA key that does not decode, whose modulus is even or has more than 16384 bits, or whose public exponent is not odd, at least 3, below the modulus and of at most 33 bits.";
	}

	/// <summary>Decodes the certificates of <paramref name="chain" /> from <paramref name="start" /> on that are DER, leaving out the others.</summary>
	/// <remarks>Only the leaf has to be DER: an implementation SHOULD be prepared to handle extraneous certificates (RFC 9846, Section 4.5.1).</remarks>
	private static List<Certificate> DecodeTolerantly(IReadOnlyList<byte[]> chain, int start = 0)
	{
		List<Certificate> certificates = new(chain.Count);
		for (int i = start; i < chain.Count; ++i)
		{
			try
			{
				certificates.Add(Certificate.Decode(chain[i]));
			}
			catch (ArgumentException)
			{
			}
		}

		return certificates;
	}

	/// <summary>Verifies a peer's handshake signature, whose scheme must be one of <paramref name="offered" /> that fits the key in <paramref name="protocol" />.</summary>
	/// <remarks>
	/// <para>
	/// The scheme must be one this side listed: in the ClientHello for the server's signatures, in the CertificateRequest for the client's (RFC 9846, Section 4.5.2; RFC 5246, Sections 7.4.1.4.1 and 7.4.8).
	/// Only the CertificateRequest may hold the legacy RSASSA-PKCS1-v1_5 code points, and only when this server offered them (RFC 9963, Section 3).
	/// </para>
	/// <para>
	/// Any other scheme, SHA-1 included, is illegal_parameter (RFC 9155, Sections 4 and 5); a signature that does not verify is decrypt_error (RFC 9846, Section 4.5.2).
	/// </para>
	/// </remarks>
	//= 5246-7.4.3-4 5246-7.4.8-2 5246-7.4.8-3 8422-2.1-2 8422-5.10-4 8701-3.1-17 8701-3.1-18 8701-4.1-5 8701-4.1-7 9155-1-1 9155-4-2
	//= 9155-5-2 9846-4.3.3-1 9846-4.3.3-6 9846-4.3.3-14 9846-4.3.3-20 9846-4.5.2-7 9846-4.5.2-8 9846-4.5.2-9 9847-D7 9963-3-2 9963-3-4
	//= 9963-4-3
	public static void VerifySignature(CertificateKey key, SignedData signature, ReadOnlySpan<byte> content, Versions protocol, IReadOnlyList<ushort> offered)
	{
		if (!offered.Contains(signature.Scheme))
		{
			throw AlertException.IllegalParameter("The signature scheme was not offered.");
		}

		SignatureScheme scheme = (SignatureScheme)signature.Scheme;
		// The original rsa_pkcs1_* code points are restricted to certificate signatures in TLS 1.3 (RFC 9846, Section 4.3.3).
		if (protocol is Versions.V13 && SignatureSchemes.IsRsaPkcs1(scheme))
		{
			throw AlertException.IllegalParameter("The rsa_pkcs1_* code points sign no 1.3 handshake message (RFC 9846, Section 4.3.3).");
		}

		if (!SignatureSchemes.Fits(scheme, key, protocol))
		{
			throw AlertException.IllegalParameter("The signature scheme does not match the certificate key.");
		}

		if (!key.Verify(scheme, content, signature.Signature))
		{
			throw AlertException.DecryptError("Signature verification failed.");
		}
	}

	/// <summary>
	/// Signs with the local key.
	/// If the key throws CryptographicException or NotSupportedException for an rsa_pss_rsae_* <paramref name="scheme" />, signs again with <paramref name="fallback" /> when there is one.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A key can report RSASSA-PSS that it cannot make, such as a PlatformRsaKey whose caller names its algorithms, so a device key that makes only RSASSA-PKCS1-v1_5 signatures, as some TPMs and smart cards do, may reveal it only by failing here.
	/// The fallback is an RSASSA-PKCS1-v1_5 scheme the peer lists (<see cref="SignatureSchemes.SelectRsaPkcs1" />); a key that prompts the user prompts twice.
	/// </para>
	/// <para>
	/// The key is the application's.
	/// ArgumentException, InvalidOperationException (including ObjectDisposedException) and NotSupportedException from the key become CryptographicException and fail the session with internal_error (RFC 9846, Section 6.2).
	/// A fixed message avoids invoking an application override of <see cref="Exception.Message" />.
	/// Other exceptions pass through as the application's (<see cref="CertificateKey.Sign" />).
	/// </para>
	/// </remarks>
	/// <exception cref="CryptographicException">The key failed to sign; a non-cryptographic cause is the inner exception.</exception>
	//= 5246-7.4.3-2 9846-4.3.3-18 9846-6.2-2 9963-3-5 9963-3-6
	public static SignedData Sign(CertificateKey key, SignatureScheme scheme, SignatureScheme? fallback, ReadOnlySpan<byte> content)
	{
		try
		{
			try
			{
				return new SignedData((ushort)scheme, key.Sign(scheme, content));
			}
			catch (Exception exception) when (exception is CryptographicException or NotSupportedException && SignatureSchemes.IsRsaPssRsae(scheme) && fallback is { } pkcs1)
			{
				return new SignedData((ushort)pkcs1, key.Sign(pkcs1, content));
			}
		}
		catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or NotSupportedException)
		{
			throw new CryptographicException("The local key failed to sign.", exception);
		}
	}

	/// <summary>Disposes only the peer's key; <see cref="ClearSecrets" /> erases the secrets.</summary>
	public void Dispose()
	{
		PeerKey?.Dispose();
	}

	/// <summary>What a peer's Certificate holds: a chain or a raw public key, and the key of the one or the other.</summary>
	public readonly record struct PeerCredential(IReadOnlyList<Certificate>? Certificates, SubjectPublicKeyInfo? RawPublicKey, CertificateKey Key);
}
