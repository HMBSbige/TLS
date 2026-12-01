namespace Tls;

/// <summary>IANA DTLS-SRTP protection profiles.</summary>
public enum DtlsSrtpProfile : ushort
{
	/// <summary>SRTP_AES128_CM_HMAC_SHA1_80 (RFC 5764, Section 4.1.2): AES-128 in counter mode, with an 80-bit HMAC-SHA1 tag.</summary>
	Aes128CmHmacSha1_80 = 0x0001,

	/// <summary>SRTP_AES128_CM_HMAC_SHA1_32 (RFC 5764, Section 4.1.2): AES-128 in counter mode, with a 32-bit HMAC-SHA1 tag for SRTP and an 80-bit one for SRTCP.</summary>
	Aes128CmHmacSha1_32 = 0x0002,

	/// <summary>SRTP_AEAD_AES_128_GCM (RFC 7714, Section 14.2): AES-128 in GCM.</summary>
	//= 7714-12-1
	AeadAes128Gcm = 0x0007,

	/// <summary>SRTP_AEAD_AES_256_GCM (RFC 7714, Section 14.2): AES-256 in GCM.</summary>
	//= 7714-12-1
	AeadAes256Gcm = 0x0008
}
