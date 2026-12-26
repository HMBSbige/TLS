using System.Buffers.Binary;
using Tls.Protocol;

namespace Tls.BogoShim;

/// <summary>Reads the ClientHello the server has parsed, including when it rejected the offered versions.</summary>
internal static class ClientHellos
{
	public static bool OffersVersion(TlsEngineBase server, DtlsProtocols version)
	{
		bool stream = server is TlsEngine;
		ReadOnlySpan<byte> body = server.GetClientHelloInfo().ClientHelloBytes.Span;
		ushort version12 = ProtocolVersion.Version12(stream);
		if (BinaryPrimitives.ReadUInt16BigEndian(body) != version12)
		{
			return false;
		}

		return TryFindExtension(body, stream, ExtensionType.SupportedVersions, out ReadOnlySpan<byte> versions)
			? ExtensionCodec.ParseUInt16List(versions, lengthSize: 1).Contains(version is DtlsProtocols.Dtls13 ? ProtocolVersion.Version13(stream) : version12)
			: version is DtlsProtocols.Dtls12;
	}

	public static bool TryFindExtension(ReadOnlySpan<byte> body, bool stream, ExtensionType type, out ReadOnlySpan<byte> data)
	{
		(int offset, int length) = ClientHello.LocateExtension(body, type, stream);
		data = offset < 0 ? default : body.Slice(offset, length);
		return offset >= 0;
	}
}
