namespace Tls.Crypto;

/// <summary>The origin of a 1.3 PSK, which sets its binder key label (RFC 9846, Section 7.1; RFC 9258, Section 5.2).</summary>
internal enum PskKind
{
	External,

	Resumption,

	/// <summary>An external PSK imported per RFC 9258.</summary>
	Imported
}
