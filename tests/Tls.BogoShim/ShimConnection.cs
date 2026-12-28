using CryptoBase.X509;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tls.Protocol;

namespace Tls.BogoShim;

/// <summary>
/// Runs one connection of a test: drives the TLS or DTLS engine with the runner's bytes or datagrams and clock, checks the handshake, and returns the runner's messages with each byte inverted.
/// </summary>
/// <remarks>The steps follow DoExchange in ssl/test/bssl_shim.cc, which the runner's tests expect.</remarks>
internal sealed class ShimConnection : IDisposable
{
	/// <summary>The size of bssl_shim's reads in DTLS; in TLS bssl_shim reads 512 bytes at a time.</summary>
	private const int ReadSize = 16384;

	/// <summary>The header of a TLS record, which ends with its length.</summary>
	private const int TlsHeaderLength = 5;

	/// <summary>The longest TLS record payload, a TLS 1.2 one with its expansion; the engine refuses a longer one once it reads its header.</summary>
	private const int MaxTlsRecordLength = (1 << 14) + 2048;

	private readonly ShimConfig _config;
	private readonly ShimContexts _contexts;
	private readonly ManualClock _clock;
	private readonly bool _isResume;

	private readonly RunnerConnection _connection;

	private readonly TlsEngineBase _session;

	private readonly DtlsEngine? _dtls;

	private readonly byte[] _output = new byte[ushort.MaxValue];

	/// <summary>DTLS echoes waiting for a KeyUpdate response to go out first.</summary>
	private Queue<byte[]>? _pendingWrites;

	/// <summary>
	/// DTLS input holds one datagram.
	/// TLS retains unconsumed bytes from <see cref="_inputOffset" /> up to <see cref="_inputEnd" />.
	/// </summary>
	private byte[] _input = [];
	private int _inputOffset;
	private int _inputEnd;

	private bool _closeNotifyReceived;

	/// <summary>Whether the runner changed the MTU, after which datagrams keep the session's packing.</summary>
	private bool _mtuChanged;

	/// <summary>Session notification count at handshake completion, used as the baseline for post-handshake tickets.</summary>
	private int _sessionsOfHandshake;

	/// <summary>The verification of the peer's credential in this connection; null before one.</summary>
	private PeerVerification? _validated;

	/// <summary>
	/// Connects to the runner.
	/// <paramref name="verification" /> is that of the session that this connection can resume, which a resumption keeps.
	/// </summary>
	public ShimConnection(ShimConfig config, ShimContexts contexts, ManualClock clock, bool isResume, PeerVerification verification)
	{
		_config = config;
		_contexts = contexts;
		_clock = clock;
		_isResume = isResume;
		Verification = verification;
		Socket socket = Connect(config);
		_connection = config.IsDtls ? new PacketAdapter(socket) : new RunnerConnection(socket);
		_session = ShimEngine.Create(config, contexts, clock);
		_dtls = _session as DtlsEngine;
	}

	/// <summary>
	/// The verification of the peer's credential: this connection's, or in a resumption the original session's, which the constructor keeps; none for a connection that verified nothing, such as one that missed its session and took a PSK.
	/// </summary>
	public PeerVerification Verification => _validated ?? (_session.IsResumed ? field : PeerVerification.None);

	/// <summary>
	/// Whether the input holds more to pass to the session: the rest of a DTLS datagram, a whole TLS record, or the header of one too long, which the session refuses without the rest.
	/// </summary>
	private bool HasInput
	{
		get
		{
			if (_dtls is not null)
			{
				return _inputOffset < _inputEnd;
			}

			int available = _inputEnd - _inputOffset;
			if (available < TlsHeaderLength)
			{
				return false;
			}

			int length = BinaryPrimitives.ReadUInt16BigEndian(_input.AsSpan(_inputOffset + 3));
			return available >= TlsHeaderLength + length || length > MaxTlsRecordLength;
		}
	}

	private ReadOnlySpan<byte> Input => _input.AsSpan(_inputOffset, _inputEnd - _inputOffset);

	public void Run()
	{
		try
		{
			Handshake();
			CheckPeerPreferences();
			_sessionsOfHandshake = _session.NewSessionNotifications;
			if (!_config.ImplicitHandshake)
			{
				CheckHandshake();
			}

			Exchange();
		}
		catch (Exception exception)
		{
			// A failed session has queued its alert, which tells the runner why.
			Flush();
			CheckEncryptedClientHelloRejection(exception);
			throw;
		}

		CheckEncryptedClientHelloRejection(null);
	}

	/// <summary>
	/// The check of DoConnection in bssl_shim.cc for a client that expects the server to reject ECH: the handshake must fail with a rejection that carries the expected retry configs; another failure stands as it is.
	/// </summary>
	private void CheckEncryptedClientHelloRejection(Exception? exception)
	{
		if (_config.ExpectedEchRetryConfigs is not { } expected)
		{
			return;
		}

		switch (exception)
		{
			case null:
				throw new ShimException("Expected ECH rejection, but connection succeeded.");
			case TlsException { Error: TlsError.EncryptedClientHelloRejected } rejection when !rejection.EncryptedClientHelloRetryConfigList.Span.SequenceEqual(expected):
				throw new ShimException("ECH retry configs did not match expectations.");
		}
	}

	public void Dispose()
	{
		_session.Dispose();
		_connection.Close();
		_connection.Dispose();
	}

	private static Socket Connect(ShimConfig config)
	{
		IPAddress loopback = config.UseIpv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
		Socket socket = new(loopback.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
		try
		{
			socket.Connect(loopback, config.Port);
			Span<byte> shimId = stackalloc byte[sizeof(ulong)];
			BinaryPrimitives.WriteUInt64LittleEndian(shimId, config.ShimId);
			socket.Send(shimId);
			return socket;
		}
		catch
		{
			socket.Dispose();
			throw;
		}
	}

	private void Handshake()
	{
		DtlsProtocols excluded = _config.ExcludedByVerifyPrefs;
		TlsEngineStatus status = _session.Handshake([], out _);
		while (true)
		{
			Flush();
			if (status is TlsEngineStatus.Complete)
			{
				if (excluded is DtlsProtocols.Dtls13 && PeerSupports13)
				{
					throw new UnimplementedException(Capabilities.SignatureAlgorithmVersion, "The runner supports 1.3 but -verify-prefs permits only 1.2; a downgraded handshake would not test its signature.");
				}

				return;
			}

			if (status is not TlsEngineStatus.NeedMoreData)
			{
				Resolve(status);
			}
			else if (!HasInput && !Receive())
			{
				// In a resumption, the runner has usually failed the connection before, which its own error tells.
				throw new ShimException("The runner closed the connection during the handshake.");
			}

			try
			{
				// After a suspension the rest of the input goes on to the handshake; once it completes, what is left belongs to Read.
				status = _session.Handshake(Input, out int consumed);
				_inputOffset += consumed;
			}
			catch (TlsException exception) when (RejectedForVersion(exception, excluded))
			{
				throw new UnimplementedException(Capabilities.SignatureAlgorithmVersion, "The server rejected the offered versions after -verify-prefs excluded one of them.");
			}
		}
	}

	/// <summary>Only a server's rejection of the offered versions can be due to the version excluded by -verify-prefs.</summary>
	private bool RejectedForVersion(TlsException exception, DtlsProtocols excluded)
	{
		if (excluded is DtlsProtocols.None || exception.Alert is not TlsAlertDescription.ProtocolVersion)
		{
			return false;
		}

		return _config.IsServer
			? exception.Error is TlsError.ProtocolError && ClientHellos.OffersVersion(_session, excluded)
			: exception.Error is TlsError.AlertReceived && _session.Core is { UsedHelloRetryRequest: false, ServerRandom.IsEmpty: true };
	}

	/// <summary>In a 1.2 handshake a 1.3 client offered supported_versions, and a 1.3 server set the downgrade sentinel.</summary>
	private bool PeerSupports13 => _config.IsServer
		? ClientHellos.OffersVersion(_session, DtlsProtocols.Dtls13)
		: _session.Core.ServerRandom.EndsWith(ServerHello.DowngradeSentinel12);

	/// <summary>Checks the negotiated properties exposed to the shim for bssl_shim's CheckHandshakeProperties.</summary>
	private void CheckHandshake()
	{
		if (_config.ExpectVerifyResult && Verification.Failed != _config.VerifyFail)
		{
			throw new ShimException("Wrong certificate verification result.");
		}

		// CheckAuthProperties expects the original stapled response on resumption.
		if (_config.ExpectOcspResponse is { } expectedOcspResponse && !Verification.OcspResponse.AsSpan().SequenceEqual(expectedOcspResponse))
		{
			throw new ShimException("OCSP response mismatch.");
		}

		// CheckAuthProperties expects the original list on resumption, and checks none for an empty expectation.
		if (_config.ExpectSignedCertificateTimestamps is { Length: > 0 } expectedTimestamps && !Verification.SignedCertificateTimestamps.AsSpan().SequenceEqual(expectedTimestamps))
		{
			throw new ShimException("SCT list mismatch.");
		}

		if (_config.ExpectVersion is not 0 && _session.NegotiatedWireVersion != _config.ExpectVersion)
		{
			throw new ShimException($"Want version {_config.ExpectVersion:x4}, got {_session.NegotiatedWireVersion:x4}.");
		}

		if (_config.ExpectCipher is not 0 && (int)_session.NegotiatedCipherSuite != _config.ExpectCipher)
		{
			throw new ShimException($"Cipher ID was {(int)_session.NegotiatedCipherSuite:x4}, wanted {_config.ExpectCipher:x4}.");
		}

		int peerScheme = (int)(_session.RemoteSignatureScheme ?? 0);
		if (_config.ExpectPeerSignatureAlgorithm is not 0 && peerScheme != _config.ExpectPeerSignatureAlgorithm)
		{
			throw new ShimException($"Peer signature algorithm was {peerScheme:x4}, wanted {_config.ExpectPeerSignatureAlgorithm:x4}.");
		}

		if (_config.ExpectCurveId is not 0 && (int)(_session.NegotiatedKeyExchangeGroup ?? 0) != _config.ExpectCurveId)
		{
			throw new ShimException($"Curve ID was {(int)(_session.NegotiatedKeyExchangeGroup ?? 0)}, wanted {_config.ExpectCurveId}.");
		}

		if (_config.ExpectExtendedMasterSecret && !_session.UsesExtendedMainSecret)
		{
			throw new ShimException("No EMS for connection when expected.");
		}

		if (_config.ExpectPeerCertFile is { } expectedChain)
		{
			CheckPeerChain(expectedChain);
		}

		bool helloRetryRequest = _session.Core.UsedHelloRetryRequest;
		if ((_config.ExpectHelloRetryRequest && !helloRetryRequest) || (_config.ExpectNoHelloRetryRequest && helloRetryRequest))
		{
			throw new ShimException($"Got {(helloRetryRequest ? "" : "no ")}HelloRetryRequest, but wanted the opposite.");
		}

		bool expectResume = _isResume && !_config.ExpectSessionMiss;
		if (_session.IsResumed != expectResume)
		{
			throw new ShimException($"Session unexpectedly was{(_session.IsResumed ? "" : " not")} reused.");
		}

		CheckNewSessionOfHandshake();

		if (_config.IsServer && _config.ExpectServerName is { } serverName && _session.TargetHostName != serverName)
		{
			throw new ShimException($"Server name mismatch: got {_session.TargetHostName ?? "none"}, want {serverName}.");
		}

		if (_config.IsServer && _config.ExpectNoServerName && _session.TargetHostName is { } unexpectedName)
		{
			throw new ShimException($"Unexpected server name {unexpectedName}.");
		}

		// Without -expect-ech-accept, bssl_shim checks that the handshake did not accept ECH.
		if (_session.IsEncryptedClientHelloAccepted != _config.ExpectEchAccept)
		{
			throw new ShimException($"ECH was {(_session.IsEncryptedClientHelloAccepted ? "" : "not ")}accepted, but wanted opposite.");
		}

		// bssl_shim checks this list in an ALPN callback that runs only when the client offers ALPN.
		if (_config.ExpectAdvertisedAlpn is { } advertised && _config.IsServer
			&& ClientHellos.TryFindExtension(_session.GetClientHelloInfo().ClientHelloBytes.Span, !_config.IsDtls, ExtensionType.ApplicationLayerProtocolNegotiation, out ReadOnlySpan<byte> alpnExtension)
			&& (alpnExtension.Length < 2 || !alpnExtension.Slice(2).SequenceEqual(Encoding.Latin1.GetBytes(advertised))))
		{
			throw new ShimException("The client offered other ALPN protocols than expected.");
		}

		// A server must report what it selected, a client what the test expects.
		string expectedAlpn = (_config.IsServer ? _config.SelectAlpn : _config.ExpectAlpn) ?? "";
		string alpn = Encoding.Latin1.GetString(_session.NegotiatedApplicationProtocol.Protocol.Span);
		if (alpn != expectedAlpn)
		{
			throw new ShimException($"Negotiated ALPN protocol '{alpn}', want '{expectedAlpn}'.");
		}

		bool hasPeerCertificate = _session.GetRemoteCertificate() is not null || _session.GetRemoteRawPublicKey() is not null;
		bool usedPskCredential = _config.PreSharedKeyCredential is not null && _session.PskIdentity is not null;
		if (_config.ExpectNoPeerCertificate || _config.Psk is not null || usedPskCredential)
		{
			if (hasPeerCertificate)
			{
				throw new ShimException("Received unexpected peer certificate.");
			}
		}
		else if ((!_config.IsServer || _config.RequireAnyClientCertificate) && !hasPeerCertificate)
		{
			throw new ShimException("Received no peer certificate but expected one.");
		}

		int selectedCredential = _contexts.SelectedIndex(_session)
			?? (usedPskCredential ? _config.PreSharedKeyCredential?.Index ?? -1 : -1);
		if (_config.ExpectSelectedCredential is { } expectedCredential && selectedCredential != expectedCredential)
		{
			throw new ShimException($"Credential {selectedCredential} was used, wanted {expectedCredential}.");
		}

		int peerCertificateType = _session.GetRemoteRawPublicKey() is null ? (int)TlsCertificateType.X509 : (int)TlsCertificateType.RawPublicKey;
		if (_config.ExpectPeerCertificateType is { } expectedType && peerCertificateType != expectedType)
		{
			throw new ShimException($"Negotiated peer cert type {peerCertificateType}, but wanted {expectedType}.");
		}
	}

	/// <summary>Checks what the peer says it accepts, and what a CertificateRequest names, as CheckPeerVerifyPrefs and CheckCertificateRequest in test_config.cc do.</summary>
	/// <remarks>bssl_shim does so in a callback, with -implicit-handshake too: a server's runs in every handshake, a client's on a CertificateRequest, which a resumption has none of.</remarks>
	private void CheckPeerPreferences()
	{
		if (!_config.IsServer && _session.IsResumed)
		{
			return;
		}

		if (_config.ExpectPeerVerifyPrefs.Count is not 0 && !(_session.PeerAdvertisedSignatureAlgorithms ?? []).Select(static scheme => (ushort)scheme).SequenceEqual(_config.ExpectPeerVerifyPrefs))
		{
			throw new ShimException($"Peer verify preferences mismatch: got {string.Join(',', _session.PeerAdvertisedSignatureAlgorithms ?? [])}.");
		}

		if (_config.ExpectClientCaList is { } names && !(_session.GetAcceptableIssuers() ?? []).Select(static name => Convert.ToHexString(name.Span)).SequenceEqual(names.Select(static name => Convert.ToHexString(name.Span))))
		{
			throw new ShimException("The names of the CertificateRequest differ from those expected.");
		}

		if (_config.ExpectCertificateTypes is { } types && !_session.Core.RequestedCertificateTypes.AsSpan().SequenceEqual(types))
		{
			throw new ShimException("Certificate types mismatch.");
		}
	}

	/// <summary>
	/// Checks whether the handshake cached a new session, as CheckHandshakeProperties in bssl_shim.cc does from its new session callback, which <see cref="EngineCore.NewSessionNotifications" /> counts.
	/// A 1.2 client caches one unless it resumed or has -expect-no-session, and -expect-session-id and -expect-no-session-id check the initial connection, a server's in the runner's tests.
	/// </summary>
	/// <remarks>The library's client keeps no session in some configurations (<see cref="ShimConfig.ClientKeepsSessions" />), where caching none is no failure.</remarks>
	private void CheckNewSessionOfHandshake()
	{
		bool cached = _session.NewSessionNotifications > 0;
		if (!_config.IsServer && !_session.Negotiated13 && cached != (!_config.ExpectNoSession && !_session.IsResumed) && (cached || _config.ClientKeepsSessions))
		{
			throw new ShimException($"New session was{(cached ? "" : " not")} cached, but we expected the opposite.");
		}

		if (!_isResume && _config.ExpectSessionId && !cached)
		{
			throw new ShimException("Session was not cached on the server.");
		}

		if (!_isResume && _config.ExpectNoSessionId && cached)
		{
			throw new ShimException("Session was unexpectedly cached on the server.");
		}
	}

	/// <summary>
	/// Checks what DoExchange in bssl_shim.cc checks after a client's exchange, before its shutdown, which ignores later tickets.
	/// A 1.2 client caches no session after its handshake, and a 1.3 client, whose tickets come after the handshake, caches one unless -expect-no-session or -shim-shuts-down, with which bssl_shim reads nothing before it shuts down.
	/// </summary>
	private void CheckNewSessionOfExchange()
	{
		if (_config.IsServer)
		{
			return;
		}

		// bssl_shim counts anew after a handshake of its own, and from the start with -implicit-handshake.
		bool cached = _session.NewSessionNotifications > (_config.ImplicitHandshake ? 0 : _sessionsOfHandshake);
		if (!_session.Negotiated13)
		{
			if (!_config.ImplicitHandshake && cached)
			{
				throw new ShimException("New session was established after the handshake.");
			}

			return;
		}

		if (cached != (!_config.ExpectNoSession && !_config.ShimShutsDown) && (cached || _config.ClientKeepsSessions))
		{
			throw new ShimException($"New session was{(cached ? "" : " not")} cached, but we expected the opposite.");
		}
	}

	/// <summary>Compares the peer chain with -expect-peer-cert-file in leaf-first order.</summary>
	private void CheckPeerChain(string file)
	{
		X509Certificate2Collection expected = [];
		expected.ImportFromPemFile(file);
		try
		{
			IReadOnlyList<Certificate> received = _session.GetRemoteCertificates() ?? [];
			if (received.Count is 0 || expected.Count is 0 || !received[0].Encoded.Span.SequenceEqual(expected[0].RawData))
			{
				throw new ShimException("Received a different leaf certificate than expected.");
			}

			if (received.Count != expected.Count || !received.Zip(expected).All(static pair => pair.First.Encoded.Span.SequenceEqual(pair.Second.RawData)))
			{
				throw new ShimException("Received a different certificate chain than expected.");
			}
		}
		finally
		{
			foreach (X509Certificate2 certificate in expected)
			{
				certificate.Dispose();
			}
		}
	}

	private void Exchange()
	{
		if (_config.ExportKeyingMaterial > 0)
		{
			Write(ExportKeyingMaterial());
		}

		if (_config.ShimWritesFirst)
		{
			byte[] initialWrite = Encoding.Latin1.GetBytes(_config.ShimInitialWrite);
			for (int i = 0; i < _config.RepeatShimInitialWrite; ++i)
			{
				Write(initialWrite);
			}
		}

		if (!_config.ShimShutsDown)
		{
			byte[] buffer = new byte[ReadSize];
			int length;
			while ((length = ReadMessage(buffer)) >= 0)
			{
				if (_config.KeyUpdate)
				{
					UpdateKeys();
				}

				for (int i = 0; i < length; ++i)
				{
					buffer[i] ^= 0xFF;
				}

				Write(buffer.AsSpan(0, length));
			}
		}

		CheckNewSessionOfExchange();

		// Without -check-close-notify, bssl_shim shuts down quietly and sends no close_notify of its own; a (D)TLS 1.2 session still answers the runner's.
		Flush();
		if (_config.CheckCloseNotify)
		{
			ShutDown();
		}
	}

	/// <summary>
	/// SSL_shutdown as bssl_shim calls it with -check-close-notify: sends close_notify, and succeeds once the peer's has arrived, which a shim that shuts down first reads for, and one that read until the runner closed must have seen.
	/// </summary>
	private void ShutDown()
	{
		TlsEngineStatus status = _session.Shutdown(_output, out int written);
		if (status is TlsEngineStatus.Complete)
		{
			Send(_output.AsSpan(0, written));
		}

		Flush();
		// SSL_shutdown fails on application data, which the peer should no longer send.
		if (_config.ShimShutsDown && Read(new byte[ReadSize]) >= 0)
		{
			throw new ShimException("Application data on shutdown.");
		}

		// SSL_shutdown fails once the connection ended without close_notify.
		if (!_closeNotifyReceived)
		{
			throw new ShimException("Unexpected SSL_shutdown result: -1 != 1");
		}
	}

	/// <summary>Exports one byte without label or context, as bssl_shim does after each read with -use-exporter-between-reads.</summary>
	private void ExportBetweenReads()
	{
		try
		{
			_session.ExportKeyingMaterial([], new byte[1]);
		}
		catch (ArgumentException exception)
		{
			throw new ShimException($"failed to export keying material: {exception.Message}");
		}
	}

	private byte[] ExportKeyingMaterial()
	{
		byte[] material = new byte[_config.ExportKeyingMaterial];
		byte[] label = Encoding.Latin1.GetBytes(_config.ExportLabel);
		try
		{
			if (_config.UseExportContext)
			{
				_session.ExportKeyingMaterial(label, Encoding.Latin1.GetBytes(_config.ExportContext), material);
			}
			else
			{
				_session.ExportKeyingMaterial(label, material);
			}
		}
		catch (ArgumentException exception)
		{
			throw new ShimException($"Failed to export keying material: {exception.Message}");
		}

		return material;
	}

	private int ReadMessage(Span<byte> buffer)
	{
		if (_config.KeyUpdateBeforeRead)
		{
			UpdateKeys();
		}

		return Read(buffer);
	}

	/// <summary>SSL_key_update, which succeeds without another KeyUpdate while one is on its way, where the engine returns false.</summary>
	private void UpdateKeys()
	{
		_session.UpdateKeys();
		Flush();
	}

	/// <returns>The non-empty application payload length, or -1 on close_notify or transport closure.</returns>
	private int Read(Span<byte> buffer)
	{
		bool resolved = false;
		while (true)
		{
			// bssl_shim ends the application exchange on either transport closure or close_notify.
			if (!resolved && !HasInput && !Receive())
			{
				return -1;
			}

			resolved = false;
			TlsEngineStatus status = _session.Read(Input, buffer, out int consumed, out int written);
			_inputOffset += consumed;
			FlushAfterInput();
			switch (status)
			{
				// SSL_read skips empty records.
				case TlsEngineStatus.Complete when written > 0:
					if (_config.UseExporterBetweenReads)
					{
						ExportBetweenReads();
					}

					return written;
				case TlsEngineStatus.Complete or TlsEngineStatus.NeedMoreData:
					break;
				case TlsEngineStatus.Closed:
					_closeNotifyReceived = true;
					return -1;
				default:
					Resolve(status);
					resolved = true;
					break;
			}
		}
	}

	private void Write(ReadOnlySpan<byte> message)
	{
		if (_pendingWrites is { Count: > 0 } || !TryWrite(message))
		{
			(_pendingWrites ??= new Queue<byte[]>()).Enqueue(message.ToArray());
		}
	}

	private bool TryWrite(ReadOnlySpan<byte> message)
	{
		switch (_session.Write(message, _output, out int written))
		{
			case TlsEngineStatus.Complete:
				Send(_output.AsSpan(0, written));
				Flush();
				return true;
			case TlsEngineStatus.NeedMoreData:
				return false;
			default:
				throw new ShimException("The session no longer writes: the connection is closed.");
		}
	}

	private void FlushAfterInput()
	{
		Flush();
		while (_pendingWrites?.TryPeek(out byte[]? message) is true && TryWrite(message))
		{
			_pendingWrites.Dequeue();
		}
	}

	/// <summary>
	/// Processes DTLS control frames in order until a datagram arrives, or reads more TLS bytes.
	/// </summary>
	/// <returns>False once the runner closed the connection.</returns>
	private bool Receive()
	{
		if (_connection is not PacketAdapter adapter)
		{
			return ReceiveBytes();
		}

		while (adapter.ReadFrame() is var (opcode, body))
		{
			switch (opcode)
			{
				case PacketAdapter.OpcodePacket:
					_input = body;
					_inputOffset = 0;
					_inputEnd = body.Length;
					return true;
				case PacketAdapter.OpcodeTimeout:
					AdvanceClock(BinaryPrimitives.ReadUInt64BigEndian(body));
					break;
				case PacketAdapter.OpcodeMtu:
					SetMtu(BinaryPrimitives.ReadUInt32BigEndian(body));
					break;
				case PacketAdapter.OpcodeExpectNextTimeout:
					CheckNextTimeout(BinaryPrimitives.ReadUInt64BigEndian(body));
					break;
				case PacketAdapter.OpcodeUpdateTimeout:
					throw new UnimplementedException(Capabilities.UpdateTimeout, "The library cannot change the initial retransmission timeout of a running session.");
				default:
					throw new ShimException($"Unexpected opcode {opcode}.");
			}
		}

		return false;
	}

	/// <summary>TLS: appends what the runner sent next to the bytes not consumed yet.</summary>
	/// <returns>False once the runner closed the connection.</returns>
	private bool ReceiveBytes()
	{
		int pending = _inputEnd - _inputOffset;
		if (_input.Length - pending < ReadSize)
		{
			byte[] larger = new byte[Math.Max(2 * _input.Length, pending + ReadSize)];
			Input.CopyTo(larger);
			_input = larger;
		}
		else
		{
			_input.AsSpan(_inputOffset, pending).CopyTo(_input);
		}

		_inputOffset = 0;
		_inputEnd = pending;
		int read = _connection.Read(_input.AsSpan(_inputEnd));
		_inputEnd += read;
		return read is not 0;
	}

	private void AdvanceClock(ulong nanoseconds)
	{
		// The acknowledgement comes first: whatever the session sends after it answers the timeout.
		((PacketAdapter)_connection).WriteTimeoutAck();
		_clock.AdvanceNanoseconds(nanoseconds);
		Dtls.HandleTimeout();
		FlushAfterInput();
	}

	private DtlsEngine Dtls => _dtls ?? throw new ShimException("A control frame came on a TLS connection.");

	private void SetMtu(uint mtu)
	{
		_mtuChanged = true;
		try
		{
			Dtls.DatagramMtu = checked((int)mtu);
		}
		catch (ArgumentOutOfRangeException)
		{
			throw new UnimplementedException(Capabilities.Mtu, $"The library does not support an MTU of {mtu}.");
		}
	}

	/// <summary>Compares GetNextTimeout with the runner's expectation in whole microseconds, as DTLSv1_get_timeout reports it.</summary>
	private void CheckNextTimeout(ulong expectedNanoseconds)
	{
		TimeSpan? timeout = Dtls.GetNextTimeout();
		string actual = timeout is { } value ? $"{value.Ticks / TimeSpan.TicksPerMicrosecond} us" : "none";
		if (expectedNanoseconds is ulong.MaxValue)
		{
			if (timeout is not null)
			{
				throw new ShimException($"Expected no timeout, but got {actual}.");
			}

			return;
		}

		ulong expected = expectedNanoseconds / 1000;
		if (timeout is not { } next || (ulong)(next.Ticks / TimeSpan.TicksPerMicrosecond) != expected)
		{
			throw new ShimException($"Expected timeout of {expected} us, but got {actual}.");
		}
	}

	private void Resolve(TlsEngineStatus status)
	{
		switch (status)
		{
			// BoringSSL's ssl_accepts_server_certificate_auth requires peer verification for certificate fallback with a PSK credential.
			// The library leaves that to the application, so the shim refuses the certificate here.
			case TlsEngineStatus.NeedsCertificateValidation when !_config.IsServer && _config.PreSharedKeyCredential is not null && !_config.VerificationIsFatal:
				_session.SetRemoteCertificateValidationResult(CertificateValidationResult.Invalid(CertificateValidationError.Unspecified, "A client with a PSK credential takes a certificate only with -verify-peer."));
				throw new ShimException("The server authenticated with a certificate, which a client with a PSK credential takes only with -verify-peer.");
			case TlsEngineStatus.NeedsCertificateValidation:
				CheckEchNameOverride();
				CheckTrustAnchors();
				_session.SetRemoteCertificateValidationResult(ValidatePeer());

				break;
			case TlsEngineStatus.CertificateRequested:
				_session.SetClientCertificateContext(_contexts.Credential);
				break;
			case TlsEngineStatus.NeedsConfiguration:
				SelectContext();
				break;
			case TlsEngineStatus.NeedsPreSharedKey when _config.FindPsk(_session.OfferedPskIdentity.Span) is { } key:
				_session.SetPreSharedKey(key);
				break;
			case TlsEngineStatus.NeedsPreSharedKey:
				_session.RejectPreSharedKey();
				break;
			default:
				throw new ShimException($"Unexpected status {status}.");
		}
	}

	/// <summary>
	/// Validates the peer's credential as bssl_shim's verify callbacks do, which accept any unless -verify-fail, and records the verification for a resumption; certificates go to <see cref="ShimCertificateValidator" /> with the stapled OCSP response.
	/// </summary>
	private CertificateValidationResult ValidatePeer()
	{
		if (_session.GetRemoteCertificate() is not null)
		{
			CertificateValidationContext context = _session.CreateCertificateValidationContext();
			_validated = new PeerVerification(_config.VerifyFail, context.StapledOcspResponse.ToArray(), _session.Core.ReceivedTimestampList);
			return new ShimCertificateValidator(_config).Validate(context);
		}

		if (_session.GetRemoteRawPublicKey() is { } rawPublicKey)
		{
			// BoringSSL treats a rejected raw public key as fatal in every verify mode, including a mismatch with -expect-peer-rpk-sha256.
			bool refused = _config.VerifyFail || !_config.MatchesExpectedRawPublicKey(rawPublicKey.Encoded.Span);
			_validated = new PeerVerification(refused, [], []);
			return refused ? ShimCertificateValidator.VerifyFailure : CertificateValidationResult.Valid;
		}

		// A client that sent no certificate.
		_validated = new PeerVerification(_config.VerifyFail, [], []);
		return _config.VerifyFail && _config.VerificationIsFatal ? ShimCertificateValidator.VerifyFailure : CertificateValidationResult.Valid;
	}

	/// <summary>
	/// After ECH rejection, CheckVerifyCallback expects SSL_get0_ech_name_override to name the public host used for certificate verification.
	/// </summary>
	private void CheckEchNameOverride()
	{
		string? nameOverride = _session.IsEncryptedClientHelloAccepted ? null : _session.EncryptedClientHelloPublicName;
		if (_config.ExpectNoEchNameOverride && nameOverride is not null)
		{
			throw new ShimException("Unexpected ECH name override.");
		}

		if (_config.ExpectEchNameOverride is { } expected && expected != nameOverride)
		{
			throw new ShimException("ECH name did not match expected value.");
		}
	}

	/// <summary>Checks what the server said of trust anchors, as CheckVerifyCallback does: whether its certificate matches those asked for, and those that it has certificates of.</summary>
	private void CheckTrustAnchors()
	{
		if (_config.ExpectPeerMatchTrustAnchor is { } expected && _session.Core.MatchesTrustAnchors != expected)
		{
			throw new ShimException($"The peer unexpectedly {(expected ? "failed to match" : "matched")} a requested trust anchor.");
		}

		if (_config.ExpectPeerAvailableTrustAnchors is { } available && !(_session.Core.AvailableTrustAnchorIds ?? []).SequenceEqual(ShimConfig.ParseTrustAnchorIds(available)))
		{
			throw new ShimException("The peer's available trust anchors did not match expectations.");
		}
	}

	/// <summary>Checks -expect-server-name when selecting the server context, as bssl_shim does in its SNI callback.</summary>
	private void SelectContext()
	{
		if (_contexts.CertificateContext is not { } context)
		{
			// Without a certificate for any name, a handshake that needs one fails with handshake_failure rather than unrecognized_name.
			_session.RejectCertificateHandshake();
			return;
		}

		if (_config.ExpectServerName is { } expected && _session.TargetHostName != expected)
		{
			_session.RejectConfiguration();
			throw new ShimException($"Server name mismatch: got {_session.TargetHostName ?? "none"}, want {expected}.");
		}

		_session.Core.SetConfiguration(context);
	}

	private void Flush()
	{
		while (_session.HasPendingOutput)
		{
			_session.DrainPendingOutput(_output, out int written);
			Send(_output.AsSpan(0, written));
		}
	}

	private void Send(ReadOnlySpan<byte> datagram)
	{
		if (_connection is not PacketAdapter adapter)
		{
			_connection.Write(datagram);
			return;
		}

		if (!_config.OneRecordPerDatagram || _config.Mtu is not 0 || _mtuChanged)
		{
			adapter.WritePacket(datagram);
			return;
		}

		while (!datagram.IsEmpty)
		{
			int length = DtlsRecords.FirstRecordLength(datagram);
			adapter.WritePacket(datagram.Slice(0, length));
			datagram = datagram.Slice(length);
		}
	}
}

/// <summary>
/// What a connection's verification of the peer's credential found, which BoringSSL keeps in the session and a resumption reports; the library verifies nothing on a resumption, so the shim carries it from one connection to the next.
/// </summary>
/// <param name="Failed">Verification failure reported by SSL_get_verify_result.</param>
/// <param name="OcspResponse">Stapled OCSP response reported by SSL_get0_ocsp_response, empty if absent.</param>
/// <param name="SignedCertificateTimestamps">The SignedCertificateTimestampList of signed_certificate_timestamp that SSL_get0_signed_cert_timestamp_list reports, empty if absent.</param>
internal readonly record struct PeerVerification(bool Failed, byte[] OcspResponse, byte[] SignedCertificateTimestamps)
{
	public static PeerVerification None { get; } = new(false, [], []);
}
