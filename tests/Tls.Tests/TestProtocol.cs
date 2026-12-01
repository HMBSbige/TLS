namespace Tls.Tests;

/// <summary>
/// The protocol a test runs, TLS or DTLS, the versions it enables, and for TLS the transport: <see cref="TlsStream" />, or <see cref="TlsPipe" /> for the TlsPipe values, which only <see cref="ProtocolTransports" /> tells apart from the Tls ones.
/// </summary>
/// <remarks>
/// Written as TestProtocol.Name in [Arguments] or [Matrix], it says which protocols the test runs, in place of <see cref="RunsTlsAttribute" /> and <see cref="RunsDtlsAttribute" />: RfcTrace reads it from the source, taking names that start with Tls for TLS and Dtls for DTLS.
/// The version bits are those of <see cref="TlsProtocols" /> and <see cref="DtlsProtocols" />.
/// </remarks>
public enum TestProtocol
{
	/// <summary>TLS 1.2 and 1.3.</summary>
	Tls = 0x03,

	Tls12 = 0x01,

	Tls13 = 0x02,

	/// <summary>DTLS 1.2 and 1.3.</summary>
	Dtls = 0x13,

	Dtls12 = 0x11,

	Dtls13 = 0x12,

	/// <summary>TLS 1.2 and 1.3 over <see cref="TlsPipe" />.</summary>
	TlsPipe = 0x23,

	TlsPipe12 = 0x21,

	TlsPipe13 = 0x22
}

internal static class TestProtocols
{
	private const int Datagram = 0x10;

	private const int Pipe = 0x20;

	private const int VersionMask = 0x03;

	extension(TestProtocol protocol)
	{
		/// <summary>Whether it is TLS rather than DTLS.</summary>
		public bool IsStream => ((int)protocol & Datagram) is 0;

		public bool IsPipe => ((int)protocol & Pipe) is not 0;

		/// <summary>The versions as <see cref="DtlsClientOptions.EnabledProtocols" /> takes them, <see cref="DtlsProtocols.Dtls12" /> standing for TLS 1.2 too.</summary>
		public DtlsProtocols Versions => (DtlsProtocols)((int)protocol & VersionMask);

		/// <summary>Replaces the version bits while preserving the protocol and transport.</summary>
		public TestProtocol WithVersions(DtlsProtocols versions)
		{
			return (TestProtocol)(((int)protocol & ~VersionMask) | ((int)versions & VersionMask));
		}
	}
}
