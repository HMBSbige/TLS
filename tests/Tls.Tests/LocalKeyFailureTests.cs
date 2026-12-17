using CryptoBase.Abstractions.Signatures;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>
/// A local key that throws when the handshake has it sign.
/// ISignatureKey.Sign throws ArgumentException, InvalidOperationException, ObjectDisposedException or CryptographicException, and a key that cannot make a scheme may throw NotSupportedException.
/// Whichever it throws, the session fails and sends internal_error (RFC 9846, Section 6.2), rather than leave the handshake halfway and the peer to time out.
/// </summary>
public class LocalKeyFailureTests : DtlsTestBase
{
	private readonly X509Certificate2 _clientCertificate = TestCertificateFactory.CreateEcdsaSelfSigned();

	[After(Test)]
	public void DisposeCertificate()
	{
		_clientCertificate.Dispose();
	}

	[Test]
	public async Task RawPublicKey_AdvertisesTheKeyCheckedBeforeTheSigningProbe()
	{
		using FailingKey key = new(TestCredentials.PrivateKey(Cert));
		using ISignatureKey replacement = TestCredentials.PrivateKey(_clientCertificate);
		// The device starts advertising a new public key while the signing handle still uses the original one.
		key.WithinEachCall = () => key.PublicKeySource = replacement;
		byte[] expected = Cert.PublicKey.ExportSubjectPublicKeyInfo();
		using DtlsEngine client = ClientEngine(new DtlsClientOptions
		{
			ServerCertificateTypes = [TlsCertificateType.RawPublicKey],
			RawPublicKeyValidationCallback = (received, _) => received.Encoded.Span.SequenceEqual(expected)
		});
		using DtlsEngine server = ServerEngine(new DtlsServerOptions { ServerRawPublicKeys = [key] });

		new SessionPump(client, server).Handshake();

		await Assert.That(server.LocalRawPublicKey is { } local && local.Encoded.Span.SequenceEqual(expected)).IsTrue();
	}

	[Test]
	[Covers("9846-6.2-2")]
	[MatrixDataSource]
	public async Task KeyDisposedBeforeItSigns_FailsTheSessionWithInternalError([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(false, true)] bool clientKey)
	{
		FailingKey key = new(TestCredentials.PrivateKey(clientKey ? _clientCertificate : Cert));
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = Options(protocol, key, clientKey);
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		key.Failure = new ObjectDisposedException(nameof(ISignatureKey));

		// The server signs its ServerKeyExchange in DTLS 1.2 and its CertificateVerify in DTLS 1.3, the client its CertificateVerify.
		Exception? error = Handshake(client, server);
		DtlsEngine signer = clientKey ? client : server;
		TlsException? received = Deliver(signer, clientKey ? server : client);

		await Assert.That((error as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(error?.InnerException?.InnerException).IsSameReferenceAs(key.Failure);
		await Assert.That(signer.Core.IsFaulted).IsTrue();
		await Assert.That(string.Join(",", SentAlerts(signer))).IsEqualTo(nameof(TlsAlertDescription.InternalError));
		// A DTLS 1.3 server that fails while it builds its first flight has sent no ServerHello, so the client has none of its handshake keys, and the alert goes out unprotected.
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
	}

	[Test]
	[Covers("9846-6.2-2")]
	[Arguments(nameof(ArgumentException))]
	[Arguments(nameof(InvalidOperationException))]
	[Arguments(nameof(ObjectDisposedException))]
	[Arguments(nameof(NotSupportedException))]
	[Arguments(nameof(CryptographicException))]
	[Arguments(nameof(UnreadableArgumentException))]
	[Arguments(nameof(UnreadableCryptographicException))]
	public async Task EachExceptionOfTheKey_ReachesThePeerAsInternalError_AndIsKeptInTheFailure(string thrown)
	{
		FailingKey key = new(TestCredentials.PrivateKey(_clientCertificate));
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = Options(DtlsProtocols.Dtls13, key, clientKey: true);
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		key.Failure = thrown switch
		{
			nameof(ArgumentException) => new ArgumentException("The key does not support the algorithm."),
			nameof(InvalidOperationException) => new InvalidOperationException("The instance does not hold the private key."),
			nameof(ObjectDisposedException) => new ObjectDisposedException(nameof(ISignatureKey)),
			nameof(NotSupportedException) => new NotSupportedException("The device does not make the signature."),
			nameof(UnreadableArgumentException) => new UnreadableArgumentException(),
			nameof(UnreadableCryptographicException) => new UnreadableCryptographicException(),
			_ => new CryptographicException("The device failed to sign.")
		};

		Exception? error = Handshake(client, server);
		TlsException? received = Deliver(client, server);

		// The client signs its CertificateVerify after the server's flight, so the server reads the alert under the handshake keys.
		// The failure retains the original exception without reading its message.
		await Assert.That((error as TlsException)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(Causes(error)).Contains(key.Failure);
		await Assert.That(client.Core.Failure).IsSameReferenceAs(error);
		await Assert.That(received?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(server.Core.IsFaulted).IsTrue();
	}

	[Test]
	[MatrixDataSource]
	public async Task KeyThatQueriesAnotherSessionWhoseClockThrows_GetsWhatTheClockThrewAsItIs([Matrix(DtlsProtocols.Dtls12, DtlsProtocols.Dtls13)] DtlsProtocols protocol, [Matrix(false, true)] bool clientKey)
	{
		// The other session has an active handshake timer and a clock that throws on subsequent reads.
		ClockFailure thrown = new();
		FailingClock otherTime = new() { Failure = () => thrown };
		using DtlsEngine other = ClientEngine(ClientOptions(protocol), new DtlsEngineOptions { TimeProvider = otherTime });
		other.Handshake([], out _);
		SessionPump.Drain(other);
		otherTime.Fails = true;
		FailingKey key = new(TestCredentials.PrivateKey(clientKey ? _clientCertificate : Cert));
		(DtlsClientOptions clientOptions, DtlsServerOptions serverOptions) = Options(protocol, key, clientKey);
		using DtlsEngine client = ClientEngine(clientOptions);
		using DtlsEngine server = ServerEngine(serverOptions);
		// Each call of the key, as it reports what it supports and as it signs, queries the other session's next timeout and records what that throws.
		ConcurrentQueue<Exception> seen = new();
		key.WithinEachCall = () =>
		{
			try
			{
				_ = other.GetNextTimeout();
			}
			catch (Exception exception)
			{
				seen.Enqueue(exception);
			}
		};

		Exception? error = Handshake(client, server);

		// The key is the application's code, which runs without the mark of the call of the engine's that runs it: the query of the other session throws what its clock threw as it is, as it does anywhere else, and the handshake completes.
		await Assert.That(error).IsNull();
		await Assert.That(seen).IsNotEmpty();
		await Assert.That(seen).All(exception => ReferenceEquals(exception, thrown));
	}

	/// <summary>Options under which the client, when <paramref name="clientKey" />, signs with <paramref name="key" /> for a server that requires its certificate, or else the server does.</summary>
	/// <remarks>Creating the context signs once to prove that the key holds its private key, so a key made to fail fails only afterwards.</remarks>
	private (DtlsClientOptions Client, DtlsServerOptions Server) Options(DtlsProtocols protocol, FailingKey key, bool clientKey)
	{
		DtlsClientOptions client = ClientOptions(protocol);
		if (clientKey)
		{
			client.ClientCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(_clientCertificate), key)];
			return (client, ServerOptionsTrusting(_clientCertificate, required: true));
		}

		DtlsServerOptions server = ServerOptions(protocol);
		server.ServerCertificateContexts = [TlsCertificateContext.Create(TestCredentials.Chain(Cert), key)];
		return (client, server);
	}

	private static Exception? Handshake(DtlsEngine client, DtlsEngine server)
	{
		try
		{
			new SessionPump(client, server).Handshake();
			return null;
		}
		catch (Exception exception)
		{
			return exception;
		}
	}

	/// <summary>Passes what <paramref name="sender" /> has queued to <paramref name="receiver" />, and returns the failure it causes there, if any.</summary>
	private static TlsException? Deliver(DtlsEngine sender, DtlsEngine receiver)
	{
		try
		{
			SessionPump.Receive(receiver, SessionPump.Drain(sender));
			return null;
		}
		catch (TlsException exception)
		{
			return exception;
		}
	}

	private static List<TlsAlertDescription> SentAlerts(DtlsEngine session)
	{
		return [.. (session.DequeueAlerts() ?? []).Where(static alert => !alert.IsReceived).Select(static alert => alert.Description)];
	}

	/// <summary>Returns the inner exceptions in order, starting with the immediate cause.</summary>
	private static List<Exception> Causes(Exception? error)
	{
		List<Exception> causes = [];
		for (Exception? inner = error?.InnerException; inner is not null; inner = inner.InnerException)
		{
			causes.Add(inner);
		}

		return causes;
	}

	/// <summary>What a key of the application's throws as it signs, of a type whose message throws as it is read.</summary>
	private sealed class UnreadableArgumentException : ArgumentException
	{
		public override string Message => throw new InvalidOperationException("The message of the key's exception cannot be read.");
	}

	/// <summary>Models a device failure whose exception message cannot be read.</summary>
	private sealed class UnreadableCryptographicException : CryptographicException
	{
		public override string Message => throw new InvalidOperationException("The message of the key's exception cannot be read.");
	}

	/// <summary>
	/// A key that signs until <see cref="Failure" /> is set and then throws it, as a disposed key or a failing device does.
	/// It runs <see cref="WithinEachCall" /> in its capability checks and as it signs, as a key that calls back into the library does.
	/// </summary>
	private sealed class FailingKey(ISignatureKey key) : ISignatureKey
	{
		public Exception? Failure { get; set; }

		public Action? WithinEachCall { get; set; }

		public ISignatureKey? PublicKeySource { get; set; }

		public bool HasPrivateKey => key.HasPrivateKey;

		public int SubjectPublicKeyInfoLength => (PublicKeySource ?? key).SubjectPublicKeyInfoLength;

		public int Pkcs8PrivateKeyLength => key.Pkcs8PrivateKeyLength;

		public bool Supports(SignatureAlgorithm algorithm)
		{
			WithinEachCall?.Invoke();
			return key.Supports(algorithm);
		}

		public int GetMaxSignatureLength(SignatureAlgorithm algorithm)
		{
			WithinEachCall?.Invoke();
			return key.GetMaxSignatureLength(algorithm);
		}

		public int Sign(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, Span<byte> destination)
		{
			WithinEachCall?.Invoke();
			return Failure is null ? key.Sign(algorithm, message, destination) : throw Failure;
		}

		public bool Verify(SignatureAlgorithm algorithm, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
		{
			return key.Verify(algorithm, message, signature);
		}

		public int ExportSubjectPublicKeyInfo(Span<byte> destination)
		{
			return (PublicKeySource ?? key).ExportSubjectPublicKeyInfo(destination);
		}

		public int ExportPkcs8PrivateKey(Span<byte> destination)
		{
			return key.ExportPkcs8PrivateKey(destination);
		}

		public void Dispose()
		{
			key.Dispose();
		}
	}
}
