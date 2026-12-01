namespace Tls.Protocol;

internal enum ContentType : byte
{
	ChangeCipherSpec = 20,
	Alert = 21,
	Handshake = 22,
	ApplicationData = 23,

	/// <summary>A DTLS 1.2 record carrying a connection ID (RFC 9146, Section 4).</summary>
	Tls12Cid = 25,
	Ack = 26,

	/// <summary>Return routability check messages (RFC 9853, Section 4).</summary>
	ReturnRoutabilityCheck = 27
}
