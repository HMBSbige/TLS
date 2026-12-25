using System.Buffers.Binary;
using System.Security.Cryptography;
using Tls.Engine;
using Tls.Protocol;

namespace Tls;

internal sealed partial class EngineCore
{
	//= 5246-6-1 9846-5-5 9853-3-4
	public bool CanCheckReturnRoutability => IsHandshakeComplete && _returnRoutability.IsNegotiated && _connectionIds.IsNegotiated;

	/// <summary>Whether a path_challenge would meet Closed: after our close_notify (RFC 9846, Section 6.1), or once the session released its keys.</summary>
	/// <remarks>Unlike <see cref="IsClosedForWriting" />, it does not throw for a disposed or failed session, so a check may ask at any step.</remarks>
	//= 9846-6.1-6
	internal bool IsClosedForPathChallenges => _localClosed || _writeEpochs.Application is null;

	public bool PathResponded { get; private set; }

	public bool PathDropped { get; private set; }

	//= 9853-5.2-3
	public bool PathAnswerForNewPath { get; private set; }

	public bool PathChallenged { get; private set; }

	/// <summary>
	/// The path_challenge answers that the last Read queued, each its own datagram (<see cref="SendRecord" />).
	/// They go where the challenge came from (RFC 9853, Section 5.4), unlike the rest of the queue.
	/// </summary>
	private readonly List<byte[]> _pathAnswers = [];

	/// <remarks>The setter enters a call, so it throws inside one, whose path answer it would otherwise change.</remarks>
	//= 9853-5.2-2
	public bool IsPreferredPath
	{
		get;
		set
		{
			using CallEntry entry = EnterCall();
			field = value;
		}
	} = true;

	/// <summary>
	/// Bytes in authenticated records accepted by the last Handshake or Read call.
	/// DtlsTransport counts these bytes toward the threefold amplification limit for an unvalidated address (RFC 9853, Section 2).
	/// </summary>
	//= 9853-5-1
	internal int AuthenticatedBytes { get; private set; }

	/// <summary>Three round trips once one was measured, otherwise one second (RFC 9853, Section 5.5).</summary>
	/// <remarks>A new path can be slower, so a measured timeout has a 100 ms floor.</remarks>
	//= 9853-5.5-1 9853-5.5-2
	internal TimeSpan PathValidationTimeout => _timer.RoundTrip is not { } roundTrip ? TimeSpan.FromSeconds(1) : roundTrip * 3 > RetransmissionTimer.MinMeasured ? roundTrip * 3 : RetransmissionTimer.MinMeasured;

	//= 9846-5-5 9853-3-4
	public TlsEngineStatus WritePathChallenge(Span<byte> destination, out int bytesWritten)
	{
		return WritePathChallenge(destination, newPath: false, samePath: false, out bytesWritten);
	}

	//= 9147-9-9 9853-3-4 9853-5.3-1 9853-9-1
	public TlsEngineStatus WriteNewPathChallenge(Span<byte> destination, out int bytesWritten)
	{
		return WritePathChallenge(destination, newPath: true, samePath: false, out bytesWritten);
	}

	//= 9147-9-9 9853-3-4 9853-5.3-1 9853-9-1
	public TlsEngineStatus WriteNewPathChallenge(Span<byte> destination, bool samePath, out int bytesWritten)
	{
		return WritePathChallenge(destination, newPath: true, samePath, out bytesWritten);
	}

	private TlsEngineStatus WritePathChallenge(Span<byte> destination, bool newPath, bool samePath, out int bytesWritten)
	{
		using CallEntry entry = EnterCall();
		bytesWritten = 0;
		ThrowIfUnavailable();
		EnsureHandshakeComplete();
		if (!CanCheckReturnRoutability)
		{
			throw new InvalidOperationException("The return routability check was not negotiated.");
		}

		TlsEngineStatus status = _returnRoutability.WriteChallenge(destination, newPath, samePath, out bytesWritten);
		if (status is TlsEngineStatus.Complete)
		{
			_keyUpdates.EndSend(accepted: true);
		}

		return status;
	}

	//= 9853-5.4-4
	public void CancelPathChallenges()
	{
		using CallEntry entry = EnterCall();
		_returnRoutability.CancelChallenges();
	}

	/// <summary>
	/// Dequeues the datagrams up to the last path_challenge answer that the last Read queued, flagging the answers.
	/// DtlsTransport sends the answers where their challenges came from and the rest to the peer.
	/// Datagrams queued after that answer stay.
	/// </summary>
	//= 9146-6-1 9853-5.4-3
	internal List<(QueuedDatagram Queued, bool PathAnswer)> TakeOutputThroughPathAnswers()
	{
		List<(QueuedDatagram Queued, bool PathAnswer)> taken = [];
		int answers = 0;
		foreach (QueuedDatagram queued in _output)
		{
			answers += IsPathAnswer(queued.Datagram) ? 1 : 0;
		}

		while (answers is not 0 && _output.TryDequeue(out QueuedDatagram queued))
		{
			bool answer = IsPathAnswer(queued.Datagram);
			answers -= answer ? 1 : 0;
			taken.Add((queued, answer));
		}

		_pathAnswers.Clear();
		return taken;
	}

	/// <summary>Compares by reference, as the queue holds the very arrays of <see cref="_pathAnswers" />.</summary>
	private bool IsPathAnswer(byte[] datagram)
	{
		foreach (byte[] answer in _pathAnswers)
		{
			if (ReferenceEquals(answer, datagram))
			{
				return true;
			}
		}

		return false;
	}

	/// <summary>The return routability check (RFC 9853): our challenges and the answers to the peer's.</summary>
	private sealed class ReturnRoutability(EngineCore session)
	{
		private const byte PathChallenge = 0;
		private const byte PathResponse = 1;
		private const byte PathDrop = 2;

		/// <summary>The type byte and the 8-byte cookie (RFC 9853, Section 4).</summary>
		private const int PathMessageSize = 9;

		/// <summary>
		/// Beyond this many outstanding challenges the oldest is forgotten.
		/// DtlsTransport keeps up to three on the old path (RFC 9853, Section 5.2) beside up to three on the new one.
		/// </summary>
		private const int MaxPathChallenges = 8;

		private readonly EngineCore _session = session;

		/// <summary>Outstanding challenge cookies, each with the new path it probes, or null.</summary>
		private readonly List<(ulong Cookie, ProbedPath? Path)> _pathChallenges = [];

		/// <summary>
		/// The path of the latest new-path challenge.
		/// It outlives its check, so a new check of that path reuses its connection ID instead of another spare.
		/// </summary>
		private ProbedPath? _probedPath;

		/// <summary>Both sides offered rrc beside connection_id (RFC 9853, Section 3).</summary>
		public bool IsNegotiated { get; set; }

		/// <summary>The longest spare connection ID that the new-path challenges took; 0 for none.</summary>
		public int LongestConnectionId
		{
			get
			{
				int longest = _probedPath?.ConnectionId?.Length ?? 0;
				foreach ((_, ProbedPath? path) in _pathChallenges)
				{
					longest = Math.Max(longest, path?.ConnectionId?.Length ?? 0);
				}

				return longest;
			}
		}

		/// <summary>Writes a path_challenge with a fresh cookie and remembers the cookie.</summary>
		/// <remarks>
		/// <para>
		/// Only the record of a new-path challenge carries the path's connection ID.
		/// The keys keep the current one, so every other record, including the request for another spare, goes out on the current path with its connection ID (RFC 9853, Section 9).
		/// </para>
		/// <para>
		/// The connection ID belongs to the path, not the challenge.
		/// When a path takes a replacement ID, all its outstanding challenges use that ID when their answers arrive.
		/// </para>
		/// <para>
		/// With <paramref name="newPath" />, the challenge reuses the path's ID or takes a spare when available, falling back to the current ID.
		/// With <paramref name="samePath" />, the new-path challenge goes where the latest one went, with its connection ID.
		/// </para>
		/// </remarks>
		//= 9147-9-9 9853-4-1 9853-5.3-1 9853-5.3-4 9853-9-1
		public TlsEngineStatus WriteChallenge(Span<byte> destination, bool newPath, bool samePath, out int bytesWritten)
		{
			bytesWritten = 0;
			if (_session._localClosed || _session._writeEpochs.Application is not { } keys)
			{
				return TlsEngineStatus.Closed;
			}

			byte[] current = keys.ConnectionId;
			ProbedPath? path = !newPath ? null : samePath && _probedPath is { } latest ? latest : new ProbedPath();
			(bool keeps, byte[]? kept) = path is not null && samePath ? FindKept(path, current) : (false, null);
			byte[]? spare = !keeps && newPath ? _session._connectionIds.PeekSpare() : null;
			byte[] connectionId = kept ?? spare ?? current;
			if (destination.Length < keys.GetOverhead(connectionId.Length) + PathMessageSize)
			{
				return TlsEngineStatus.DestinationTooSmall;
			}

			// From here the record, the spare taken and the registered challenge commit together or the session halts: a challenge sealed but not registered would have its answer go unrecognized.
			Span<byte> message = stackalloc byte[PathMessageSize];
			try
			{
				using EngineCall.Scope call = EngineCall.Begin();
				// RFC 9853, Section 8: a fresh cookie each time, so an old answer cannot be replayed.
				message[0] = PathChallenge;
				RandomNumberGenerator.Fill(message.Slice(1));
				bytesWritten = _session._writeEpochs.SealApplication(ContentType.ReturnRoutabilityCheck, message, destination, connectionId);
				// Taking a spare requests another, which may go out at once under the same keys with the current connection ID.
				byte[]? carried = keeps ? kept : spare is null ? null : _session._connectionIds.TakeSpare();
				if (_pathChallenges.Count is MaxPathChallenges)
				{
					_pathChallenges.RemoveAt(0);
				}

				if (path is not null)
				{
					if (!keeps)
					{
						path.ConnectionId = carried;
						path.Retired = false;
					}

					_probedPath = path;
				}

				_pathChallenges.Add((BinaryPrimitives.ReadUInt64BigEndian(message.Slice(1)), path));
			}
			catch (Exception exception)
			{
				throw _session.Halt(exception);
			}

			return TlsEngineStatus.Complete;
		}

		/// <summary>Forgets the outstanding challenges; the latest new path keeps its spare for a new check of that path.</summary>
		public void CancelChallenges()
		{
			_pathChallenges.Clear();
		}

		/// <summary>
		/// A cid_immediate NewConnectionId retired the connection IDs the probed paths showed (RFC 9147, Section 9).
		/// The challenges still await answers, but an answer switches to none of those IDs.
		/// The next challenge to such a path uses a spare when available, falling back to the current connection ID.
		/// </summary>
		//= 9147-9-1 9853-9-1
		public void RetireConnectionIds()
		{
			_probedPath?.Retire();
			foreach ((_, ProbedPath? path) in _pathChallenges)
			{
				path?.Retire();
			}
		}

		/// <summary>
		/// The connection ID that another challenge to <paramref name="path" /> reuses (RFC 9853, Section 9).
		/// While a challenge to it is outstanding, that is the one the path shows.
		/// After its check ended, it is the spare the path showed, unless that is now our current ID, which no new path may show.
		/// Nothing is reused once retired.
		/// </summary>
		/// <returns>Whether a connection ID is reused, and which; null for the current one.</returns>
		//= 9147-9-1 9853-9-1
		private (bool Keeps, byte[]? ConnectionId) FindKept(ProbedPath path, byte[] current)
		{
			if (path.Retired)
			{
				return (false, null);
			}

			foreach ((_, ProbedPath? awaited) in _pathChallenges)
			{
				if (awaited == path)
				{
					return (true, path.ConnectionId);
				}
			}

			return path.ConnectionId is { } shown && !shown.AsSpan().SequenceEqual(current) ? (true, shown) : (false, null);
		}

		/// <summary>Answers a path_challenge at once, and takes the answer to one of ours (RFC 9853, Section 5.4).</summary>
		//= 9853-4-1 9853-4-2 9853-4-3 9853-5.2-1 9853-5.2-2 9853-5.2-3 9853-5.4-1 9853-5.4-2 9853-5.4-4 9853-9-1
		public void Handle(ReadOnlySpan<byte> data)
		{
			if (data.IsEmpty)
			{
				throw AlertException.Decode("Empty return_routability_check.");
			}

			// Unknown message types are ignored (RFC 9853, Section 4).
			if (data[0] > PathDrop)
			{
				return;
			}

			if (data.Length is not PathMessageSize)
			{
				// RFC 9853, Section 5.4: the initiator silently discards an invalid path_response or path_drop.
				if (data[0] is PathChallenge)
				{
					throw AlertException.Decode("Malformed path_challenge.");
				}

				_session.DiscardRecord(RecordDiscardReason.MalformedPathAnswer, data.Length);
				return;
			}

			if (data[0] is PathChallenge)
			{
				// A non-preferred path returns path_drop with the challenge cookie (RFC 9853, Section 5.2).
				// None follows our close_notify (RFC 9846, Section 6.1).
				Span<byte> response = stackalloc byte[PathMessageSize];
				data.CopyTo(response);
				response[0] = _session.IsPreferredPath ? PathResponse : PathDrop;
				if (_session.SendRecord(ContentType.ReturnRoutabilityCheck, response) is { } answer)
				{
					_session._pathAnswers.Add(answer);
					_session.PathChallenged = true;
				}

				return;
			}

			int index = FindChallenge(BinaryPrimitives.ReadUInt64BigEndian(data.Slice(1)));
			if (index < 0)
			{
				_session.DiscardRecord(RecordDiscardReason.UnmatchedPathAnswer, data.Length);
			}
			else
			{
				ProbedPath? path = _pathChallenges[index].Path;
				_session._connectionIds.AnsweredNewPath = path?.ConnectionId;
				_session.PathAnswerForNewPath = path is not null;
				_pathChallenges.RemoveAt(index);
				_session.PathResponded = data[0] is PathResponse;
				_session.PathDropped = data[0] is PathDrop;
			}
		}

		/// <remarks>Searching outstanding cookies by index avoids allocating a closure for each path_response or path_drop.</remarks>
		private int FindChallenge(ulong cookie)
		{
			for (int index = 0; index < _pathChallenges.Count; ++index)
			{
				if (_pathChallenges[index].Cookie == cookie)
				{
					return index;
				}
			}

			return -1;
		}

		/// <summary>A new path that challenges probe, and the connection ID it shows.</summary>
		//= 9853-9-1
		private sealed class ProbedPath
		{
			/// <summary>
			/// The spare the path's challenges carry; an answer switches the session to it.
			/// Null for the current ID (no spare left) and once retired.
			/// </summary>
			public byte[]? ConnectionId { get; set; }

			/// <summary>A cid_immediate NewConnectionId retired the path's connection ID, until a challenge to the path takes another.</summary>
			public bool Retired { get; set; }

			public void Retire()
			{
				ConnectionId = null;
				Retired = true;
			}
		}
	}
}
