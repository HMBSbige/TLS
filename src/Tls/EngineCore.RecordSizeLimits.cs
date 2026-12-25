using Tls.Protocol;
using Tls.Records;

namespace Tls;

internal sealed partial class EngineCore
{
	//= 8449-4-2
	private int LocalRecordSizeLimit(Versions protocol)
	{
		int maximum = RecordSizeExtensions.MaxRecordSizeLimit(protocol);
		return Math.Min(_settings.RecordSizeLimit ?? maximum, maximum);
	}

	//= 8449-4-2 8449-4-8
	private int AddRecordSizeLimit(List<Extension> extensions, Versions protocol)
	{
		int local = LocalRecordSizeLimit(protocol);
		extensions.Add(new Extension(ExtensionType.RecordSizeLimit, RecordSizeExtensions.WriteRecordSizeLimit(local)));
		return local;
	}

	//= 8449-4-4 8449-5-2 8449-5-3
	private void AcceptRecordSizeLimit(List<Extension> extensions)
	{
		if (Extension.Find(extensions, ExtensionType.RecordSizeLimit) is not { } data)
		{
			return;
		}

		// Check the pair before the generic unsolicited-extension check (RFC 8449, Section 5).
		if (Extension.Find(extensions, ExtensionType.MaxFragmentLength) is not null)
		{
			throw AlertException.IllegalParameter("The server answered both max_fragment_length and record_size_limit.");
		}

		int remote = RecordSizeExtensions.ParseRecordSizeLimit(data);
		if (remote > RecordSizeExtensions.MaxRecordSizeLimit(_protocol))
		{
			throw AlertException.IllegalParameter($"The server's record_size_limit {remote} exceeds the protocol maximum.");
		}

		ApplyRecordSizeLimit(remote, LocalRecordSizeLimit(_protocol));
	}

	//= 8449-4-2 8449-4-3 8449-4-8 8449-5-1
	private void AnswerRecordSizeLimit(ClientHello hello, List<Extension> extensions)
	{
		if (hello.FindExtension(ExtensionType.RecordSizeLimit) is { } data)
		{
			// A client may offer versions with higher limits (RFC 8449, Section 4).
			int remote = RecordSizeExtensions.ParseRecordSizeLimit(data);
			int local = AddRecordSizeLimit(extensions, _protocol);
			ApplyRecordSizeLimit(remote, local);
		}
	}

	//= 8449-4-1 8449-4-6 8449-4-7
	private void ApplyRecordSizeLimit(int remote, int local)
	{
		// The limit also covers protected records up to and including EncryptedExtensions.
		if (LongestProtectedPlaintext > local)
		{
			throw AlertException.RecordOverflow("A record that came before the record_size_limit was settled is longer than the limit.");
		}

		_writeEpochs.Limit = new RecordSizeLimit(remote);
		_readEpochs.Limit = new RecordSizeLimit(local);
	}
}
