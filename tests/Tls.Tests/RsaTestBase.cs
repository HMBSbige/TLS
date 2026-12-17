using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

/// <summary>Generates an RSA key only for cases that need the RSA certificate.</summary>
public abstract class RsaTestBase : DtlsTestBase
{
	private X509Certificate2? _rsaCertificate;

	protected X509Certificate2 RsaCertificate => _rsaCertificate ??= TestCertificateFactory.CreateRsaSelfSigned();

	[After(Test)]
	public void DisposeRsaCertificate()
	{
		_rsaCertificate?.Dispose();
	}
}
