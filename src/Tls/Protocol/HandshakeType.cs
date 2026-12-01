namespace Tls.Protocol;

internal enum HandshakeType : byte
{
	HelloRequest = 0,
	ClientHello = 1,
	ServerHello = 2,
	HelloVerifyRequest = 3,
	NewSessionTicket = 4,
	EncryptedExtensions = 8,
	RequestConnectionId = 9,
	NewConnectionId = 10,
	Certificate = 11,
	ServerKeyExchange = 12,
	CertificateRequest = 13,
	ServerHelloDone = 14,
	CertificateVerify = 15,
	ClientKeyExchange = 16,
	Finished = 20,
	/// <summary>A (D)TLS 1.2 server's stapled OCSP response (RFC 6066, Section 8); 1.3 carries it in the Certificate.</summary>
	CertificateStatus = 22,
	KeyUpdate = 24,
	CompressedCertificate = 25,
	MessageHash = 254
}
