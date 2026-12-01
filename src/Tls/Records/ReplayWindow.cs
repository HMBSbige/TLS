using System.Numerics;

namespace Tls.Records;

/// <summary>A sliding anti-replay window over the sequence numbers of one protected epoch (RFC 9147, Section 4.5.1; RFC 4303, Section 3.4.3).</summary>
/// <remarks>
/// The bits sit in a ring of 64-bit words with a word to spare, so that moving the window on clears the words it leaves rather than shifting the whole bitmap (RFC 6479, Section 2).
/// Epoch 0, whose records anyone can send under any number, keeps <see cref="RecentRecordNumbers" /> instead.
/// </remarks>
/// <param name="size">How many sequence numbers the window tracks, the newest included; older ones count as replays.</param>
//= 9147-4.5.1-1
internal sealed class ReplayWindow(int size = ReplayWindow.Dtls12DefaultSize)
{
	/// <summary>The default size under DTLS 1.2: "a window size of 64 is preferred and SHOULD be employed as the default" (RFC 6347, Section 4.1.2.6).</summary>
	//= 6347-4.1.2.6-5 6347-4.1.2.6-6 9147-4.5.1-5
	public const int Dtls12DefaultSize = 64;

	/// <summary>
	/// The default size under DTLS 1.3, whose window is to be "large enough to handle any plausible reordering, which depends on the data rate" (RFC 9147, Section 4.5.1): about 10 ms of 1200-byte records at 1 Gbit/s.
	/// </summary>
	//= 9147-4.5.1-5
	public const int Dtls13DefaultSize = 1024;

	//= 9147-4.5.1-5
	private readonly ulong[] _words = new ulong[BitOperations.RoundUpToPowerOf2((uint)(size + 63) / 64 + 1)];
	//= 9147-4.5.1-5
	private readonly int _size = size;

	/// <summary>The highest sequence number accepted so far, valid when <see cref="HasValue" /> is true.</summary>
	//= 6347-4.1.2.6-2 9147-4.5.1-2
	public ulong Highest { get; private set; }

	//= 6347-4.1.2.6-2 9147-4.5.1-2
	public bool HasValue { get; private set; }

	/// <summary>Returns true for previously accepted records and sequence numbers below the window.</summary>
	//= 6347-4.1.2.6-1 6347-4.1.2.6-C1 9147-4.5.1-3
	public bool IsReplay(ulong sequence)
	{
		if (!HasValue || sequence > Highest)
		{
			return false;
		}

		return Highest - sequence >= (ulong)_size || (_words[WordIndex(sequence)] & Bit(sequence)) is not 0;
	}

	/// <summary>Records an accepted sequence number; call only after <see cref="IsReplay" /> returned false.</summary>
	//= 5246-6.1-1 6347-4.1.2.6-1
	public void Accept(ulong sequence)
	{
		if (!HasValue)
		{
			HasValue = true;
			Highest = sequence;
		}
		else if (sequence > Highest)
		{
			// The words between the old and the new highest one held numbers that are now out of the window.
			ulong words = (sequence >> 6) - (Highest >> 6);
			if (words >= (ulong)_words.Length)
			{
				Array.Clear(_words);
			}
			else
			{
				for (ulong word = (Highest >> 6) + 1; word <= sequence >> 6; ++word)
				{
					_words[(int)(word & (ulong)(_words.Length - 1))] = 0;
				}
			}

			Highest = sequence;
		}

		_words[WordIndex(sequence)] |= Bit(sequence);
	}

	//= 6347-4.1.2.6-1
	private int WordIndex(ulong sequence)
	{
		return (int)((sequence >> 6) & (ulong)(_words.Length - 1));
	}

	//= 6347-4.1.2.6-1
	private static ulong Bit(ulong sequence)
	{
		return 1UL << (int)(sequence & 63);
	}
}
