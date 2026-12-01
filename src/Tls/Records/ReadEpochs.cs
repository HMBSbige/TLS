namespace Tls.Records;

/// <summary>The read side of the record layer: the epochs whose records the peer may still send, in the order their keys were installed.</summary>
/// <param name="windowSize">The size of the anti-replay window of each epoch (RFC 9147, Section 4.5.1), or null for the default of its version.</param>
internal sealed class ReadEpochs(int? windowSize) : IDisposable
{
	private readonly List<ReadEpoch> _epochs = [];

	/// <summary>Epoch 0's duplicate check (RFC 9147, Section 4.5.1; RFC 6347, Section 4.1.2.6).</summary>
	/// <remarks>Epoch 0 carries a few handshake records, some before the version is known, so it keeps the smaller default.</remarks>
	//= 6347-4.1.2.6-2 6347-4.1.2.6-6 6347-4.1.2.6-7 9147-4.5.1-5
	public RecentRecordNumbers Plaintext { get; } = new(windowSize ?? ReplayWindow.Dtls12DefaultSize);

	/// <summary>The bound that this side negotiated for the records it receives (RFC 8449, Section 4; RFC 6066, Section 4).</summary>
	public RecordSizeLimit Limit { get; set; }

	/// <summary>
	/// The largest authenticated DTLSInnerPlaintext, tracked so the negotiated limit can also be checked against records up to and including EncryptedExtensions.
	/// </summary>
	public int LongestProtectedPlaintext { get; private set; }

	public void NoteProtectedPlaintext(int length)
	{
		LongestProtectedPlaintext = Math.Max(LongestProtectedPlaintext, length);
	}

	/// <summary>
	/// Client application keys staged until the server receives Finished.
	/// A record in this epoch indicates arrival without delivering application data (RFC 9147, Section 5.8.1).
	/// </summary>
	//= 9147-5.8.1-4
	public ReadEpoch? Staged { get; private set; }

	//= 9147-5.8.1-4
	public void Add(RecordProtection keys)
	{
		_epochs.Add(Create(keys));
	}

	//= 9147-5.8.1-4
	public void Stage(RecordProtection keys)
	{
		Staged?.Dispose();
		Staged = Create(keys);
	}

	//= 9147-5.8.1-4
	public void AddStaged()
	{
		if (Staged is { } staged)
		{
			_epochs.Add(staged);
			Staged = null;
		}
	}

	//= 6347-4.1.2.6-2 6347-4.1.2.6-6 6347-4.1.2.6-7 9147-4.5.1-1 9147-4.5.1-5 9147-5.8.1-4
	private ReadEpoch Create(RecordProtection keys)
	{
		return new ReadEpoch(keys, windowSize ?? (keys.Protocol is Versions.V13 ? ReplayWindow.Dtls13DefaultSize : ReplayWindow.Dtls12DefaultSize));
	}

	/// <summary>The epoch with this number, as a DTLS 1.2 header carries it in full.</summary>
	public ReadEpoch? Find(ulong epoch)
	{
		foreach (ReadEpoch candidate in _epochs)
		{
			if (candidate.Epoch == epoch)
			{
				return candidate;
			}
		}

		return null;
	}

	/// <summary>The newest DTLS 1.3 epoch whose low two bits are those of a unified header (RFC 9147, Section 4.2.2).</summary>
	//= 9147-4.2.2-2 9147-4.2.2-4 9147-8-4 9846-4.7.3-8
	public ReadEpoch? FindByLowBits(ulong bits)
	{
		for (int i = _epochs.Count - 1; i >= 0; --i)
		{
			ReadEpoch candidate = _epochs[i];
			if (candidate.Keys.Protocol is Versions.V13 && (candidate.Epoch & 3) == bits)
			{
				return candidate;
			}
		}

		return null;
	}

	//= 9147-5.8.1-4
	public ReadEpoch? FindStagedByLowBits(ulong bits)
	{
		return Staged is { } staged && (staged.Epoch & 3) == bits ? staged : null;
	}

	/// <summary>Whether keys of a later epoch than <paramref name="epoch" /> exist, which shows that the peer has moved on from it.</summary>
	public bool HasNewerThan(ulong epoch)
	{
		foreach (ReadEpoch candidate in _epochs)
		{
			if (candidate.Epoch > epoch)
			{
				return true;
			}
		}

		return false;
	}

	public void Remove(ReadEpoch epoch)
	{
		if (_epochs.Remove(epoch))
		{
			epoch.Dispose();
		}
	}

	public void Remove(ulong epoch)
	{
		if (Find(epoch) is { } entry)
		{
			Remove(entry);
		}
	}

	//= 9147-4.2.1-2
	public long? NextRetirement
	{
		get
		{
			long? next = null;
			foreach (ReadEpoch epoch in _epochs)
			{
				if (epoch.RetireAt is { } at && (next is not { } earliest || at < earliest))
				{
					next = at;
				}
			}

			return next;
		}
	}

	/// <summary>Schedules the release of an epoch at <paramref name="at" />, unless it is due sooner.</summary>
	//= 9147-4.2.1-1 9147-4.2.1-2 9147-5.8.1-2 9846-7.2-1
	public void Retire(ulong epoch, long at)
	{
		if (Find(epoch) is { } entry && (entry.RetireAt is not { } retireAt || at < retireAt))
		{
			entry.RetireAt = at;
		}
	}

	/// <summary>Schedules the release of the DTLS 1.3 application epochs before <paramref name="epoch" /> not already scheduled.</summary>
	//= 9147-4.2.1-1 9147-4.2.1-2 9147-8-5 9846-7.2-1
	public void RetireApplicationEpochsBefore(ulong epoch, long at)
	{
		foreach (ReadEpoch candidate in _epochs)
		{
			if (candidate is { Epoch: >= 3, RetireAt: null } && candidate.Epoch < epoch)
			{
				candidate.RetireAt = at;
			}
		}
	}

	//= 9147-4.2.1-1 9147-4.2.1-2 9147-5.8.1-2 9147-8-5 9846-7.2-1
	public void RemoveRetired(long now)
	{
		for (int i = _epochs.Count - 1; i >= 0; --i)
		{
			ReadEpoch epoch = _epochs[i];
			if (epoch.RetireAt <= now)
			{
				_epochs.RemoveAt(i);
				epoch.Dispose();
			}
		}
	}

	/// <summary>Disposes the DTLS 1.3 application epochs before <paramref name="epoch" />; the handshake epoch stays.</summary>
	public void RemoveApplicationEpochsBefore(ulong epoch)
	{
		for (int i = _epochs.Count - 1; i >= 0; --i)
		{
			ReadEpoch candidate = _epochs[i];
			if (candidate.Epoch >= 3 && candidate.Epoch < epoch)
			{
				_epochs.RemoveAt(i);
				candidate.Dispose();
			}
		}
	}

	public void Dispose()
	{
		foreach (ReadEpoch epoch in _epochs)
		{
			epoch.Dispose();
		}

		_epochs.Clear();
		Staged?.Dispose();
		Staged = null;
	}
}
