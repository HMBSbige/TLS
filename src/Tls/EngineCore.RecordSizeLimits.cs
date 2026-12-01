using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	/// <summary>Negotiates record_size_limit (RFC 8449) and max_fragment_length (RFC 6066, Section 4).</summary>
	/// <remarks>
	/// <para>
	/// Each endpoint's advertised record_size_limit bounds its peer's protected records (RFC 8449, Section 4).
	/// A configured max_fragment_length applies in both directions when negotiated.
	/// A server that receives both ignores max_fragment_length; a client that receives both fails the handshake (RFC 8449, Section 5).
	/// A server accepts max_fragment_length whenever it comes alone, as accepting only shrinks records and refusing would not change what the client can take.
	/// </para>
	/// <para>
	/// record_size_limit applies to records protected by keys of the handshake that set it (RFC 8449, Section 4).
	/// max_fragment_length also bounds unprotected records after negotiation (RFC 6066, Section 4).
	/// A session has one handshake, so the limits hold for the whole session, KeyUpdates included.
	/// </para>
	/// </remarks>
	private sealed class RecordSizeLimits(EngineCore session)
	{
		private readonly EngineCore _session = session;

		/// <summary>Our advertised record_size_limit, which bounds what we receive once the peer advertised one too.</summary>
		private int _advertised;

		public int? MaxFragmentLength { get; private set; }

		/// <summary>The peer's record_size_limit once both sides advertised one.</summary>
		public int? RemoteRecordSizeLimit { get; private set; }

		/// <summary>The current context, read each time, as SetConfiguration may replace it before the server answers.</summary>
		private ContextSettings Settings => _session._settings;

		/// <summary>The context's limit, capped at the protocol maximum (RFC 8449, Section 4).</summary>
		//= 8449-4-2
		private int Advertised(Versions protocol)
		{
			int maximum = RecordSizeExtensions.MaxRecordSizeLimit(protocol);
			return Math.Min(Settings.RecordSizeLimit ?? maximum, maximum);
		}

		/// <remarks>
		/// A client that asks for a length keeps its own records within it from the ClientHello on.
		/// The server accepts the length before the client learns of it (RFC 6066, Section 4), and no RFC says which client records sent in between, such as a ClientHello sent again, it may hold to the length.
		/// Smaller records are always allowed, so keeping within the length from the start costs only fragmentation.
		/// Received records are held to the length only once it is negotiated.
		/// </remarks>
		//= 6066-4-1 6066-4-7 7925-15-1 8449-4-2 8449-4-8 8449-5-4
		public void AddClientExtensions(List<Extension> extensions, Versions highest)
		{
			if (Settings.MaxFragmentLength is { } length)
			{
				extensions.Add(new Extension(ExtensionType.MaxFragmentLength, RecordSizeExtensions.WriteMaxFragmentLength(length)));
				_session._writeEpochs.Limit = RecordSizeLimit.FromMaxFragmentLength(length);
			}

			_advertised = Advertised(highest);
			extensions.Add(new Extension(ExtensionType.RecordSizeLimit, RecordSizeExtensions.WriteRecordSizeLimit(_advertised)));
		}

		/// <summary>Takes the server's answer from its 1.2 ServerHello or 1.3 EncryptedExtensions.</summary>
		//= 6066-4-6 7925-15-1 8449-4-4 8449-5-2 8449-5-3
		public void AcceptServerExtensions(List<Extension> extensions)
		{
			byte[]? limit = Extension.Find(extensions, ExtensionType.RecordSizeLimit);
			byte[]? fragment = Extension.Find(extensions, ExtensionType.MaxFragmentLength);
			if (limit is not null && fragment is not null)
			{
				// Offering both extensions is valid, but a server response containing both is fatal (RFC 8449, Section 5).
				throw AlertException.IllegalParameter("The server answered both max_fragment_length and record_size_limit.");
			}

			if (fragment is not null)
			{
				// RFC 6066, Section 4: an answer that differs from the requested length is illegal_parameter.
				int length = RecordSizeExtensions.ParseMaxFragmentLength(fragment);
				MaxFragmentLength = length == Settings.MaxFragmentLength ? length : throw AlertException.IllegalParameter("The server's max_fragment_length differs from the requested one.");
			}

			if (limit is not null)
			{
				// RFC 8449, Section 4: a client MAY abort with illegal_parameter on a limit above the protocol maximum.
				int value = RecordSizeExtensions.ParseRecordSizeLimit(limit);
				RemoteRecordSizeLimit = value <= RecordSizeExtensions.MaxRecordSizeLimit(_session._protocol) ? value : throw AlertException.IllegalParameter($"The server's record_size_limit {value} exceeds the protocol maximum.");
				_advertised = Math.Min(_advertised, RecordSizeExtensions.MaxRecordSizeLimit(_session._protocol));
			}

			Apply();
		}

		/// <summary>
		/// A server that resumes a 1.2 session sends no RFC 6066 extensions, and the length lasts for the session (RFC 6066, Sections 1.1 and 4).
		/// </summary>
		//= 7925-15-1
		public void Resume12(int? sessionLength)
		{
			if (MaxFragmentLength is null && sessionLength is not null)
			{
				MaxFragmentLength = sessionLength;
				Apply();
			}
		}

		/// <summary>
		/// The max_fragment_length a ClientHello asks for.
		/// One beside record_size_limit is ignored, even when invalid (RFC 8449, Section 5); an invalid one alone is illegal_parameter (RFC 6066, Section 4).
		/// </summary>
		//= 6066-4-5 8449-5-1
		public static int? RequestedMaxFragmentLength(ClientHello hello)
		{
			return hello.FindExtension(ExtensionType.RecordSizeLimit) is null && hello.FindExtension(ExtensionType.MaxFragmentLength) is { } fragment
				? RecordSizeExtensions.ParseMaxFragmentLength(fragment)
				: null;
		}

		/// <remarks>
		/// A resumed 1.2 session keeps the length of its original session without answering it (RFC 6066, Sections 1.1 and 4).
		/// record_size_limit is negotiated again (RFC 8449, Section 4).
		/// </remarks>
		//= 6066-1.1-4 6066-4-3 6066-4-4 8449-4-2 8449-4-3 8449-4-8 8449-5-1
		public void Answer(ClientHello hello, List<Extension> extensions)
		{
			int? requested = RequestedMaxFragmentLength(hello);
			if (hello.FindExtension(ExtensionType.RecordSizeLimit) is { } limit)
			{
				// RFC 8449, Section 4: a server does not hold the client to the protocol maximum, which a version or extension unknown to it may raise.
				RemoteRecordSizeLimit = RecordSizeExtensions.ParseRecordSizeLimit(limit);
				_advertised = Advertised(_session._protocol);
				extensions.Add(new Extension(ExtensionType.RecordSizeLimit, RecordSizeExtensions.WriteRecordSizeLimit(_advertised)));
			}
			else if (requested is { } length)
			{
				MaxFragmentLength = length;
				if (!(_session._context.Resumed && _session._protocol is Versions.V12))
				{
					extensions.Add(new Extension(ExtensionType.MaxFragmentLength, RecordSizeExtensions.WriteMaxFragmentLength(length)));
				}
			}

			Apply();
		}

		/// <summary>
		/// Bounds the records each side sends: by max_fragment_length both ways, by record_size_limit once both sides advertised one, or by the protocol alone.
		/// </summary>
		/// <remarks>
		/// <para>
		/// A record_size_limit also covers records that arrived before it was settled, as long as they came under keys of this handshake (RFC 8449, Section 4).
		/// A TLS or DTLS 1.3 client rejects an earlier oversized protected record with record_overflow when it processes EncryptedExtensions.
		/// In 1.2 the ServerHello settles it before any record is protected.
		/// </para>
		/// <para>
		/// max_fragment_length bounds only records after it is negotiated (RFC 6066, Section 4), so earlier records are not checked against it.
		/// </para>
		/// </remarks>
		//= 6066-4-7 7925-15-1 8449-4-1 8449-4-6 8449-4-7
		private void Apply()
		{
			if (MaxFragmentLength is { } length)
			{
				_session._writeEpochs.Limit = _session._readEpochs.Limit = RecordSizeLimit.FromMaxFragmentLength(length);
			}
			else if (RemoteRecordSizeLimit is { } remote)
			{
				if (_session.LongestProtectedPlaintext > _advertised)
				{
					throw AlertException.RecordOverflow("A record that came before the record_size_limit was settled is longer than the limit.");
				}

				_session._writeEpochs.Limit = RecordSizeLimit.FromRecordSizeLimit(remote);
				_session._readEpochs.Limit = RecordSizeLimit.FromRecordSizeLimit(_advertised);
			}
			else
			{
				_session._writeEpochs.Limit = _session._readEpochs.Limit = default;
			}
		}
	}
}
