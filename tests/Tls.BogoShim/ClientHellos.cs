using System.Buffers.Binary;

namespace Tls.BogoShim;

/// <summary>Reads extensions from the ClientHello body returned by <see cref="TlsEngineBase.TryGetClientHelloBytes" />.</summary>
internal static class ClientHellos
{
	public const ushort ApplicationLayerProtocolNegotiation = 16;

	/// <summary>Finds the data of an extension in a ClientHello body, where in DTLS legacy_cookie follows legacy_session_id.</summary>
	public static bool TryFindExtension(ReadOnlySpan<byte> body, bool dtls, ushort type, out ReadOnlySpan<byte> data)
	{
		data = default;
		int offset = 2 + 32;
		if (!TrySkip(body, ref offset, 1) || (dtls && !TrySkip(body, ref offset, 1)) || !TrySkip(body, ref offset, 2) || !TrySkip(body, ref offset, 1) || body.Length < offset + 2)
		{
			return false;
		}

		ReadOnlySpan<byte> extensions = body.Slice(offset + 2);
		while (extensions.Length >= 4)
		{
			ushort extensionType = BinaryPrimitives.ReadUInt16BigEndian(extensions);
			int length = BinaryPrimitives.ReadUInt16BigEndian(extensions.Slice(2));
			if (extensions.Length < 4 + length)
			{
				return false;
			}

			if (extensionType == type)
			{
				data = extensions.Slice(4, length);
				return true;
			}

			extensions = extensions.Slice(4 + length);
		}

		return false;
	}

	/// <summary>Skips a vector with a length prefix of <paramref name="lengthSize" /> bytes.</summary>
	private static bool TrySkip(ReadOnlySpan<byte> body, ref int offset, int lengthSize)
	{
		if (body.Length < offset + lengthSize)
		{
			return false;
		}

		int length = lengthSize is 1 ? body[offset] : BinaryPrimitives.ReadUInt16BigEndian(body.Slice(offset));
		offset += lengthSize + length;
		return body.Length >= offset;
	}
}
