namespace Tls.Engine;

/// <summary>
/// Carries an exception that application code threw inside an engine call (<see cref="EngineCall" />) to the end of that call, where the engine fails the session with the original exception (<see cref="EngineCore.Halt" />, <see cref="EngineCore.FailCertificateValidation" />).
/// The application never sees the wrapper.
/// </summary>
/// <remarks>
/// <para>
/// The engine identifies application exceptions by this wrapper, not by type or identity: the type may match the engine's own (a CryptographicException from the clock, a TlsException naming an alert), and the application may reuse the same instance elsewhere.
/// EngineCore.Fail maps the wrapper to internal_error and gives the application its original exception.
/// </para>
/// <para>
/// The message does not read the inner exception, because an application type may override <see cref="Exception.Message" /> to throw.
/// </para>
/// </remarks>
internal sealed class ApplicationFailure(Exception thrown) : Exception("The application's code threw within a call of the engine's.", thrown)
{
	public Exception Thrown { get; } = thrown;
}
