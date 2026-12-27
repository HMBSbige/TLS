using System.Security.Cryptography;
using Tls.Crypto;
using Tls.Protocol;
using HpkeKem = Tls.Crypto.HpkeKem;

namespace Tls.Engine;

/// <summary>A server ECHConfig with its private key (RFC 9849, Section 7.1).</summary>
/// <remarks>
/// Pinning the serialized private key prevents GC relocation before <see cref="Dispose" /> erases it.
/// Each decryption imports a temporary stack copy during HPKE setup (<see cref="HpkeKem.SetupBaseRecipient" />).
/// Keeping an imported key for the config's lifetime would save a few microseconds per decryption, but GC compaction could leave unerased copies, and ClientHelloInners have no forward secrecy (RFC 9849, Section 10.10.5): such a copy decrypts every recorded one.
/// </remarks>
internal sealed class EchServerKey : IDisposable
{
	private readonly byte[] _privateKey;
	private readonly Lock _sync = new();
	private bool _disposed;

	public const int IdLength = 8;

	/// <summary>Keeps a copy of the serialized <paramref name="privateKey" />.</summary>
	public EchServerKey(EchConfig config, HpkeKem kem, ReadOnlySpan<byte> privateKey)
	{
		Config = config;
		Kem = kem;
		Id = IdOf(config.Raw);
		_privateKey = GC.AllocateArray<byte>(privateKey.Length, pinned: true);
		privateKey.CopyTo(_privateKey);
	}

	public EchConfig Config { get; }

	public HpkeKem Kem { get; }

	/// <summary>
	/// A SHA-256 prefix of the ECHConfig, by which a HelloRetryRequest cookie names the key (RFC 9849, Section 7.1.1).
	/// The config_id cannot serve, as several keys may share it (Section 4.1).
	/// </summary>
	public byte[] Id { get; }

	/// <summary>Test hook after the private key copy releases the lock, when the ring may destroy the key.</summary>
	internal Action? KeyTaken { get; set; }

	public static byte[] IdOf(ReadOnlySpan<byte> config)
	{
		Span<byte> digest = stackalloc byte[SHA256.HashSizeInBytes];
		HashFunctions.Hash(HashKind.Sha256, config, digest);
		return digest.Slice(0, IdLength).ToArray();
	}

	/// <summary>Copies the private key for one decryption; the caller clears the copy after the HPKE setup.</summary>
	/// <remarks>
	/// The ring may destroy the key while a handshake still holds it, and <see cref="Dispose" /> erases it in place.
	/// Copying under the lock avoids decrypting with half-erased bytes; HPKE setup runs outside it, so disposal waits for no decryption.
	/// </remarks>
	/// <param name="destination">At least Nsk bytes.</param>
	/// <returns>False once the key is destroyed.</returns>
	public bool TryCopyPrivateKey(Span<byte> destination)
	{
		lock (_sync)
		{
			if (_disposed)
			{
				return false;
			}

			_privateKey.CopyTo(destination);
		}

		KeyTaken?.Invoke();
		return true;
	}

	/// <summary>Whether the key equals <paramref name="privateKey" />, in constant time; false once destroyed.</summary>
	public bool HoldsPrivateKey(ReadOnlySpan<byte> privateKey)
	{
		lock (_sync)
		{
			return !_disposed && CryptographicOperations.FixedTimeEquals(_privateKey, privateKey);
		}
	}

	public void Dispose()
	{
		lock (_sync)
		{
			_disposed = true;
			CryptographicOperations.ZeroMemory(_privateKey);
		}
	}
}
