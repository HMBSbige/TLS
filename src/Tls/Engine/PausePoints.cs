using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.Net;
using System.Runtime.ExceptionServices;

namespace Tls.Engine;

/// <summary>What <see cref="PausePoints.Start{TSource, TConfiguration}" /> takes from the owner of an engine: the engine, its logger and its selector.</summary>
/// <remarks>Implemented by a struct of the owner, so calls bind directly without allocation.</remarks>
internal interface IPauseSource<TConfiguration> where TConfiguration : TlsConfigurationBase
{
	/// <summary>Used under the owner's lock only.</summary>
	TlsEngineBase Engine { get; }

	/// <summary>Logs the session store calls.</summary>
	ILogger Logger { get; }

	/// <summary>The call of the current ServerConfigurationSelector for <paramref name="clientHello" />; null when there is none.
	/// Called under the lock.</summary>
	Func<CancellationToken, ValueTask<TConfiguration?>>? SelectConfiguration(TlsClientHelloInfo clientHello);

	/// <summary>The failure message when a handshake needs a ServerConfigurationSelector the server lacks; it names the protocol's options.</summary>
	string NoConfigurationSelector { get; }
}

/// <summary>
/// Resolves certificate validation, PSK lookup, configuration selection and session store lookups on the thread pool.
/// <see cref="Start{TSource, TConfiguration}" /> reads inputs under the owner's lock, and <see cref="Pause.Resolve" /> applies the result under the same lock.
/// CertificateRequested is resolved immediately with no client certificate.
/// The application code runs outside the lock because it may block or call back, and the engine is not thread-safe.
/// </summary>
/// <remarks>
/// Reading and resolving still run some application code under the lock (the clock, the logger, the PSK key's memory, the clock of stored session keys); the owner refuses mutating calls from it.
/// Either half may fail the session; it then throws and sends nothing, leaving the alert to the owner.
/// </remarks>
internal static class PausePoints
{
	/// <summary>Starts what resolves the pause for <paramref name="status" />, under the owner's lock.</summary>
	/// <returns>The call that runs, or null when the pause was resolved at once, or <paramref name="status" /> is no pause.</returns>
	//= 6066-3-9 9846-4.3.4-1 9846-4.5.1-3 9846-4.5.1.2-5 9846-9.2-18 9846-9.2-19 9846-C.5-1
	public static Pause? Start<TSource, TConfiguration>(TSource source, TlsEngineStatus status) where TSource : IPauseSource<TConfiguration> where TConfiguration : TlsConfigurationBase
	{
		TlsEngineBase engine = source.Engine;
		switch (status)
		{
			case TlsEngineStatus.NeedsCertificateValidation:
				return StartCertificateValidation(engine);
			case TlsEngineStatus.CertificateRequested:
				engine.SetClientCertificateContext(null);
				return null;
			case TlsEngineStatus.NeedsPreSharedKey:
				return StartPreSharedKey(engine);
			case TlsEngineStatus.NeedsStoredSession:
				return StartStoredSessionLookup(engine, source.Logger);
			case TlsEngineStatus.NeedsConfiguration:
				return StartConfigurationSelection<TSource, TConfiguration>(source);
			default:
				return null;
		}
	}

	/// <summary>
	/// Starts the certificate validator on the thread pool, under the owner's lock.
	/// A validator that takes seconds for online revocation checks, or blocks while building a chain, holds up neither the caller, its cancellation nor the connection's timers.
	/// Whatever it throws fails the engine with internal_error (<see cref="EngineCore.FailCertificateValidation" />).
	/// The library's own rules may refuse what the validator accepted.
	/// </summary>
	//= 9325-7.5-1
	private static Pause StartCertificateValidation(TlsEngineBase engine)
	{
		CertificateValidation.Request request = engine.Core.CreateCertificateValidation();
		return Pause<CertificateValidation.Verdict>.Start(request.RunAsync, static (core, exception) => core.FailCertificateValidation(exception), static (engine, verdict) => engine.Core.ResolveCertificateValidation(verdict));
	}

	private static Pause? StartPreSharedKey(TlsEngineBase engine)
	{
		if (engine.Core.PskResolver is not { } resolver)
		{
			engine.ResolvePreSharedKey(null);
			return null;
		}

		ReadOnlyMemory<byte> identity = engine.OfferedPskIdentity;
		return Pause<ReadOnlyMemory<byte>?>.Start(token => resolver(identity, token), FailCallback, static (engine, key) => engine.ResolvePreSharedKey(key));
	}

	private static Pause? StartStoredSessionLookup(TlsEngineBase engine, ILogger logger)
	{
		if (engine.Core.SessionStore is not { } store)
		{
			engine.ResolveStoredSession(null);
			return null;
		}

		ReadOnlyMemory<byte> key = engine.StoredSessionKey;
		TimeSpan timeout = engine.Core.SessionStoreTimeout;
		TimeProvider time = engine.Core.TimeProvider;
		EndPoint? peer = engine.Core.PeerEndPoint;
		return Pause<ReadOnlyMemory<byte>?>.Start(token => SessionStoreCalls.LookUpAsync(store, key, timeout, time, logger, peer, token), FailCallback, static (engine, record) => engine.ResolveStoredSession(record));
	}

	private static Pause? StartConfigurationSelection<TSource, TConfiguration>(TSource source) where TSource : IPauseSource<TConfiguration> where TConfiguration : TlsConfigurationBase
	{
		TlsEngineBase engine = source.Engine;
		if (source.SelectConfiguration(new TlsClientHelloInfo(engine.TargetHostName, engine.GetAcceptableIssuers(), engine.Core.ClientHelloBody, engine.Core.ClientHelloOuterBody)) is not { } select)
		{
			// Certificate authentication is needed, but the configuration has neither a certificate nor a selector (e.g. external PSKs only).
			// The server fails with handshake_failure (RFC 9846, Section 4.2.1) rather than leave the client waiting.
			engine.Core.FailWith(new TlsException(TlsError.ProtocolError, TlsAlertDescription.HandshakeFailure, source.NoConfigurationSelector), TlsAlertDescription.HandshakeFailure);
			return null;
		}

		return Pause<TConfiguration?>.Start(select, FailCallback, static (engine, selected) =>
		{
			if (selected is null)
			{
				engine.RejectConfiguration();
			}
			else
			{
				engine.Core.ResolveConfiguration(selected);
			}
		});
	}

	private static Exception FailCallback(EngineCore core, Exception exception)
	{
		return core.FailCallback(exception);
	}

	/// <summary>The application call of a pause, started on the thread pool with its own token (<see cref="ApplicationCall" />).</summary>
	/// <remarks>
	/// An abandoned call has its token canceled in the background, its result dropped, and its exception observed.
	/// Consuming a result leaves its token uncanceled so application cancellation handlers cannot erase key material before the engine copies it.
	/// </remarks>
	internal abstract class Pause(ApplicationCall call)
	{
		/// <summary>Completes once the call ended, and never faults nor is canceled.</summary>
		public Task Ended => call.Ended;

		protected ApplicationCall Call => call;

		/// <summary>Under the owner's lock, once <see cref="Ended" /> completed: takes the call's outcome into the engine.</summary>
		/// <exception cref="Exception">The session's failure, as what the call threw, or as the engine refused what it returned.</exception>
		public abstract void Resolve(TlsEngineBase engine);

		/// <summary>Gives the call up when the operation waiting for it ends otherwise.</summary>
		public void Abandon()
		{
			call.Abandon();
		}
	}

	internal sealed class Pause<T> : Pause
	{
		private readonly Task<T> _result;
		private readonly Func<EngineCore, Exception, Exception> _fail;
		private readonly Action<TlsEngineBase, T> _resolve;

		private Pause(ApplicationCall call, Task<T> result, Func<EngineCore, Exception, Exception> fail, Action<TlsEngineBase, T> resolve) : base(call)
		{
			_result = result;
			_fail = fail;
			_resolve = resolve;
		}

		/// <summary>Starts <paramref name="callback" /> on the thread pool.</summary>
		/// <remarks>
		/// <paramref name="fail" /> fails the engine for what the call threw, under the lock, and returns the failure to throw.
		/// <paramref name="resolve" /> takes the call's result into the engine, under the lock.
		/// </remarks>
		public static Pause<T> Start(Func<CancellationToken, ValueTask<T>> callback, Func<EngineCore, Exception, Exception> fail, Action<TlsEngineBase, T> resolve)
		{
			ApplicationCall call = ApplicationCall.Start(callback, out Task<T> result);
			return new Pause<T>(call, result, fail, resolve);
		}

		public override void Resolve(TlsEngineBase engine)
		{
			T value;
			try
			{
				// A task canceled without an exception of the call's creates its exception here.
				value = _result.GetAwaiter().GetResult();
			}
			catch (Exception exception)
			{
				Call.Abandon();
				Exception failure = _fail(engine.Core, exception);
				if (failure == exception)
				{
					throw;
				}

				// Rethrown with the original stack: the application's exception, the wrapped clock failure of the library's own validator (EngineCore.FailCertificateValidation), or an earlier failure of the session.
				ExceptionDispatchInfo.Throw(failure);
				throw new UnreachableException();
			}

			// The token stays usable until the engine took the result, such as a key whose memory the application reads with it.
			try
			{
				_resolve(engine, value);
			}
			finally
			{
				Call.Complete();
			}
		}
	}
}
