using Microsoft.Extensions.Logging;
using System.Net;
using Tls.Engine;

namespace Tls.Connections;

internal sealed partial class DatagramConnection
{
	/// <summary>Path validation state, allocated on the first record with a known sender.</summary>
	private PathValidation? _pathValidation;

	/// <summary>Has the return routability check look at the record that the engine read last, from <see cref="DatagramPath.Sender" />.</summary>
	private PathStep TrackPeer()
	{
		return Path.Sender is { } sender ? (_pathValidation ??= new PathValidation(this)).Track(sender) : PathStep.None;
	}

	private void TakePathStep(in Step step, PathStep path)
	{
		switch (path)
		{
			case PathStep.Challenge:
				_challengeDue = true;
				WakeOutbound(step);
				break;
			case PathStep.AnswerSender:
				WakeOutbound(step);
				break;
		}
	}

	/// <summary>
	/// Validates a candidate peer address after a newer authenticated record arrives (RFC 9853).
	/// Paces challenges to the old or candidate address and limits amplification on the candidate path.
	/// Selects the connection ID for that path and routes responses to the challenger.
	/// </summary>
	/// <remarks>Record and timer steps update validation state, and the outbound pump sends the resulting datagrams.</remarks>
	private sealed class PathValidation(DatagramConnection connection)
	{
		private readonly DtlsEngine _engine = connection._engine;
		private readonly DatagramPath _path = connection.Path;
		private readonly ILogger _logger = connection._logger;

		/// <summary>The check of a new address the peer appeared at, while it runs (RFC 9853, Section 5).</summary>
		private PathCheck? _check;

		/// <summary>
		/// Remembers the most recently probed candidate that was not adopted so a retry uses the same connection ID (RFC 9853, Section 9).
		/// </summary>
		private SocketAddress? _probedCandidate;

		/// <summary>Last unvalidated address logged, to suppress consecutive duplicate messages.</summary>
		private SocketAddress? _unfollowedAddress;

		public bool IsChecking => _check is not null;

		/// <summary>When the running check's timer T or its next challenge is due, as a timestamp of the engine's clock; null when no check runs.</summary>
		public long? NextDeadline => _check is { } check ? check.NextChallengeDue is { } next && next < check.Deadline ? next : check.Deadline : null;

		/// <summary>
		/// Follows the peer to a new address once an authenticated, newer record came from there and the address passed its check (RFC 9146, Section 6; RFC 9853, Section 5).
		/// </summary>
		//= 9146-6-1 9147-11-6 9846-6.1-6 9853-3.1-1 9853-5-1 9853-5.2-3 9853-5.4-1 9853-5.4-3
		public PathStep Track(SocketAddress sender)
		{
			if (_path.Peer is not { } peer)
			{
				return PathStep.None;
			}

			bool fromPeer = sender.Equals(peer);
			bool budgetRaised = false;
			if (_check is { } running && sender.Equals(running.Candidate) && _engine.Core.AuthenticatedBytes is not 0)
			{
				// Authenticated bytes from the candidate increase its amplification budget (RFC 9853, Section 2).
				running.Received += _engine.Core.AuthenticatedBytes;
				budgetRaised = true;
			}

			if (_engine.PathChallenged && !fromPeer)
			{
				// RFC 9853, Section 5.4: the response goes back to the challenger's address, unless no peer can be there.
				TakeOutputFor(sender, answered: SocketAddresses.CanBePeer(sender));
				return PathStep.AnswerSender;
			}

			if (_check is { } check)
			{
				if (_engine.PathResponded || _engine.PathDropped)
				{
					return HandleAnswer(check, sender);
				}

				if (fromPeer && _engine.CanUpdatePeerAddress && !check.OnOldPath)
				{
					// Section 8.1.2: a newer record on the old path takes the peer back there, against an attacker who forwards copies.
					LogPeerAddressKept(check, "a newer record came over the old path");
					End();
					return PathStep.None;
				}

				if (budgetRaised && check.AwaitsBudget)
				{
					check.AwaitsBudget = false;
					return PathStep.Challenge;
				}

				// A move during a check is not followed (RFC 9853, Section 5).
				return PathStep.None;
			}

			if (fromPeer || !_engine.CanUpdatePeerAddress)
			{
				return PathStep.None;
			}

			// RFC 9146, Section 6 and RFC 9147, Section 11: without a way to check the new address, the peer stays at the old one.
			if (!_engine.CanCheckReturnRoutability)
			{
				LogAddressNotFollowed(sender, "the return routability check was not negotiated");
				return PathStep.None;
			}

			// Only an injected datagram comes from an address that no peer can have, and no challenge goes there.
			if (!SocketAddresses.CanBePeer(sender))
			{
				LogAddressNotFollowed(sender, "no peer can be at the new address");
				return PathStep.None;
			}

			// Nothing follows the session's close_notify (RFC 9846, Section 6.1), so no challenge could check the new address.
			if (_engine.Core.IsClosedForPathChallenges)
			{
				LogAddressNotFollowed(sender, "no challenge can follow the close_notify");
				return PathStep.None;
			}

			// The record that started the check is the first from the new address, and counts toward its amplification budget.
			_check = new PathCheck(SocketAddresses.Clone(sender)) { Received = _engine.Core.AuthenticatedBytes, Revisits = sender.Equals(_probedCandidate) };
			if (_logger.IsEnabled(LogLevel.Debug))
			{
				_logger.PeerAddressCheckStarted(_engine.Core.PeerEndPoint, SocketAddresses.ToEndPoint(sender), _path.PeerAddressValidation);
			}

			return StartChallenges(_check, oldPath: _path.PeerAddressValidation is DtlsPeerAddressValidation.EnhancedReturnRoutabilityCheck);
		}

		/// <summary>
		/// Timer T ran out: unanswered challenges on the old path lead to the basic check (RFC 9853, Section 5.2), those on the new path end the check (Section 5.1: "If T expires, the peer address binding is not updated").
		/// Before that, the next challenge to the same address may be due (Section 5.3).
		/// </summary>
		/// <remarks>The challenges on the old path stay valid through the basic check: a late answer still shows that the old path works.</remarks>
		//= 9853-5.2-5 9853-5.3-1 9853-5.3-3
		public PathStep HandleTimeout()
		{
			if (_check is not { } check)
			{
				return PathStep.None;
			}

			long now = ReadClock();
			if (now >= check.Deadline)
			{
				if (check.OnOldPath)
				{
					return StartChallenges(check, oldPath: false);
				}

				LogPeerAddressKept(check, check switch
				{
					{ Challenges: not 0 } => "the new address did not answer in time",
					{ WriteSideClosed: true } => "no challenge can follow the close_notify",
					_ => "no challenge went to the new address"
				});
				End();
				return PathStep.None;
			}

			return check.NextChallengeDue is { } due && now >= due ? PathStep.Challenge : PathStep.None;
		}

		/// <summary>
		/// Writes the next challenge, alone in a datagram (RFC 9853, Section 5.3), into <paramref name="buffer" />, and selects its destination.
		/// Returns zero if no check or peer is available, the candidate's amplification budget is insufficient, or the session closed its write side.
		/// </summary>
		//= 5246-6.2.1-6 9846-6.1-6 9853-5-1 9853-5.3-1 9853-5.3-2 9853-5.3-3 9853-9-1
		public int WriteChallenge(Span<byte> buffer, out SocketAddress? destination)
		{
			destination = null;
			if (_check is not { } check || _path.Peer is not { } peer)
			{
				return 0;
			}

			int written = 0;
			TlsEngineStatus status;
			if (check.OnOldPath)
			{
				status = _engine.WritePathChallenge(buffer, out written);
			}
			else
			{
				// RFC 9853, Section 5: what goes to the unvalidated address stays within three times the authenticated bytes from there.
				// The engine reuses the candidate's ID when possible, otherwise choosing a spare or the current ID (RFC 9853, Section 9).
				long room = Math.Min(buffer.Length, (3 * check.Received) - check.Sent);
				status = room > 0 ? _engine.WriteNewPathChallenge(buffer.Slice(0, (int)room), samePath: check.Challenges is not 0 || check.Revisits, out written) : TlsEngineStatus.DestinationTooSmall;
			}

			switch (status)
			{
				case TlsEngineStatus.Complete:
					break;
				case TlsEngineStatus.Closed:
					// Nothing follows the session's close_notify (RFC 9846, Section 6.1), and the challenges sent await their answers until T runs out.
					check.WriteSideClosed = true;
					return 0;
				case TlsEngineStatus.DestinationTooSmall when !check.OnOldPath:
					// Another record from the new address raises the limit, and the challenge goes then, unless T runs out first.
					check.AwaitsBudget = true;
					return 0;
				default:
					// A datagram has room for a record with the current connection ID (EngineCore.ConnectionIds.Fits), so the challenge to the old path fits.
					throw new InvalidOperationException($"Cannot write a path_challenge: {status}.");
			}

			if (check.OnOldPath)
			{
				destination = peer;
			}
			else
			{
				check.Sent += written;
				check.ProbedCandidate = true;
				destination = check.Candidate;
			}

			++check.Challenges;
			check.NextChallenge = ReadClock() + Timestamps.ToTicks(_engine.Core.TimeProvider, check.Pace);
			return written;
		}

		/// <summary>
		/// Ends the check when a challenge to the candidate could not be sent, whatever the path threw: an injected datagram may have named an address that the system refuses.
		/// A later eligible record can start another check (RFC 9853, Section 5).
		/// </summary>
		public void ChallengeLost()
		{
			if (_check is { } check)
			{
				LogPeerAddressKept(check, "the challenge to the new address could not be sent");
				End();
			}
		}

		/// <remarks>
		/// A check sends the challenges of <see cref="DtlsEngine.WritePathChallenge" /> to the peer's address, which only the check's end changes.
		/// It sends those of <see cref="DtlsEngine.WriteNewPathChallenge(Span{byte}, bool, out int)" /> to its candidate.
		/// The engine forgets them all when the check ends, so an answer belongs to this check, and <see cref="DtlsEngine.PathAnswerForNewPath" /> tells which address its challenge went to.
		/// </remarks>
		//= 9146-6-1 9147-9-9 9147-11-6 9853-5.2-3 9853-5.2-4 9853-5.4-4 9853-9-1
		private PathStep HandleAnswer(PathCheck check, SocketAddress sender)
		{
			if (!_engine.PathAnswerForNewPath)
			{
				if (_engine.PathResponded)
				{
					// RFC 9853, Section 5.2: "the initiator MUST continue using the previously valid address".
					// The old path answered, wherever the datagram came from: a copy that an attacker sends ahead carries the same answer (Section 8.1.2).
					LogPeerAddressKept(check, "the old path answered");
					End();
					return PathStep.None;
				}

				// Section 5.2: the peer prefers another path, so the new address gets the basic check, unless T has led to it already.
				return check.OnOldPath ? StartChallenges(check, oldPath: false) : PathStep.None;
			}

			// Section 5.1: only the address the challenge went to shows that it receives; an answer from elsewhere shows nothing.
			if (!sender.Equals(check.Candidate))
			{
				return PathStep.None;
			}

			if (_engine.PathResponded)
			{
				_path.Adopt(check.Candidate);
				// After adoption, DTLS 1.3 can switch to the probed path's ID or a spare (RFC 9853, Section 9).
				if (check.Candidate.Equals(_path.Peer))
				{
					_engine.UseNewPeerConnectionId();
					EndPoint moved = SocketAddresses.ToEndPoint(check.Candidate);
					_logger.PeerAddressChanged(_engine.Core.PeerEndPoint, moved);
					_engine.Core.PeerEndPoint = moved;
				}
				else
				{
					LogPeerAddressKept(check, "another connection holds the address");
				}
			}
			else
			{
				// A path_drop from the candidate leaves the current path in use.
				LogPeerAddressKept(check, "the peer prefers another path");
			}

			End();
			return PathStep.None;
		}

		private void LogPeerAddressKept(PathCheck check, string reason)
		{
			if (_logger.IsEnabled(LogLevel.Debug))
			{
				_logger.PeerAddressKept(_engine.Core.PeerEndPoint, SocketAddresses.ToEndPoint(check.Candidate), reason);
			}
		}

		/// <summary>Logs why no check starts for <paramref name="sender" />, once for consecutive records from there.</summary>
		private void LogAddressNotFollowed(SocketAddress sender, string reason)
		{
			if (!sender.Equals(_unfollowedAddress) && _logger.IsEnabled(LogLevel.Debug))
			{
				_unfollowedAddress = SocketAddresses.Clone(sender);
				_logger.PeerAddressKept(_engine.Core.PeerEndPoint, SocketAddresses.ToEndPoint(sender), reason);
			}
		}

		/// <summary>
		/// Arms timer T for the challenges to the old path or to the candidate, the first of which goes at once (RFC 9853, Section 5.5).
		/// Once the session has closed its write side, no challenge can go, so the check ends instead, whether timer T ran out on the old path or a path_drop came.
		/// </summary>
		//= 9846-6.1-6 9853-5.3-1 9853-5.3-3
		private PathStep StartChallenges(PathCheck check, bool oldPath)
		{
			if (_engine.Core.IsClosedForPathChallenges)
			{
				LogPeerAddressKept(check, "no challenge can follow the close_notify");
				End();
				return PathStep.None;
			}

			TimeSpan timer = _engine.Core.PathValidationTimeout;
			long now = ReadClock();
			check.OnOldPath = oldPath;
			check.Deadline = now + Timestamps.ToTicks(_engine.Core.TimeProvider, timer);
			check.Pace = timer / PathCheck.ChallengesPerPath;
			check.Challenges = 0;
			check.NextChallenge = now;
			check.AwaitsBudget = false;
			return PathStep.Challenge;
		}

		/// <summary>Reads the engine's clock for the check: what the application's clock throws fails the session (<see cref="EngineCore.HaltCallback" />).</summary>
		private long ReadClock()
		{
			try
			{
				return _engine.Core.TimeProvider.GetTimestamp();
			}
			catch (Exception exception)
			{
				throw _engine.Core.HaltCallback(exception);
			}
		}

		/// <summary>
		/// Ends the check, whose cookies no answer may use any more (RFC 9853, Section 5.1).
		/// A probed candidate that the peer did not move to keeps its connection ID for its next check.
		/// </summary>
		//= 9853-5.2-5 9853-5.4-4 9853-9-1
		private void End()
		{
			if (_check is { ProbedCandidate: true } check)
			{
				_probedCandidate = check.Candidate.Equals(_path.Peer) ? null : check.Candidate;
			}

			_check = null;
			_engine.CancelPathChallenges();
		}

		/// <summary>
		/// Takes from the engine's queue the responses to a path_challenge from another address than the peer's, and what the engine queued before them, which go out in order ahead of what it queues next.
		/// Responses go to <paramref name="destination" />, where the challenge came from (RFC 9853, Section 5.4); the rest goes to the current peer address, never to one that no check verified (RFC 9146, Section 6).
		/// <paramref name="answered" /> is false for an address that no peer can have, and the responses are then dropped.
		/// </summary>
		//= 9146-6-1 9853-5.4-3
		private void TakeOutputFor(SocketAddress destination, bool answered)
		{
			SocketAddress? challenger = answered ? SocketAddresses.Clone(destination) : null;
			foreach ((QueuedDatagram queued, bool answer) in _engine.Core.TakeOutputThroughPathAnswers())
			{
				if (!answer)
				{
					connection._addressed.Enqueue(new AddressedDatagram(queued.Datagram, null, queued.OfFlight));
				}
				else if (challenger is not null)
				{
					connection._addressed.Enqueue(new AddressedDatagram(queued.Datagram, challenger, queued.OfFlight));
				}
			}
		}
	}

	/// <summary>A running check of a new address the peer appeared at, with what goes to and comes from it for the anti-amplification limit (RFC 9853, Section 2).</summary>
	//= 9853-5.3-1
	private sealed class PathCheck(SocketAddress candidate)
	{
		/// <summary>
		/// The challenges sent to each address a check probes, a third of timer T apart.
		/// RFC 9853 allows one per round trip (Section 5.3), and T spans three round trips once one was measured (Section 5.5).
		/// </summary>
		public const int ChallengesPerPath = 3;

		public SocketAddress Candidate { get; } = candidate;

		/// <summary>Whether the challenges still go to the old path, as the enhanced check's first do (RFC 9853, Section 5.2).</summary>
		public bool OnOldPath { get; set; }

		/// <summary>When timer T runs out for the address the challenges go to.</summary>
		public long Deadline { get; set; }

		/// <summary>The interval between challenges, paced to decrease the chance of loss (RFC 9853, Section 5.3).</summary>
		public TimeSpan Pace { get; set; }

		public int Challenges { get; set; }

		public long NextChallenge { get; set; }

		/// <summary>Whether the next challenge waits for more from the candidate, as it would exceed the anti-amplification limit.</summary>
		public bool AwaitsBudget { get; set; }

		/// <summary>The bytes of the records from the candidate that the engine authenticated.</summary>
		public long Received { get; set; }

		public long Sent { get; set; }

		/// <summary>Whether a challenge went to the candidate, whose connection ID the candidate then keeps for its next check.</summary>
		public bool ProbedCandidate { get; set; }

		/// <summary>Whether an earlier check sent challenges to the candidate, whose connection ID the challenges of this one carry again.</summary>
		public bool Revisits { get; init; }

		/// <summary>Whether a challenge found the session's write side closed: no other goes, and those sent await their answers until timer T runs out, which ends the check.</summary>
		public bool WriteSideClosed { get; set; }

		/// <summary>When the timer has the next challenge go, or null when none is to go on its own.</summary>
		public long? NextChallengeDue => Challenges < ChallengesPerPath && !AwaitsBudget && !WriteSideClosed ? NextChallenge : null;
	}

	/// <summary>What the return routability check sends next.</summary>
	private enum PathStep
	{
		None,

		/// <summary>A path_challenge to the old address (RFC 9853, Section 5.2) or to the new one (Section 5.1), as the check stands.</summary>
		Challenge,

		/// <summary>The path_response to a challenge from another address than the peer's.</summary>
		AnswerSender
	}
}
