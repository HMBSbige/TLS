namespace Tls;

/// <summary>Caller-driven DTLS state machine that performs no I/O and starts no timers for the session.</summary>
/// <remarks>
/// <para>
/// The call order, failure and reentrancy rules of <see cref="TlsEngineBase" /> apply.
/// Call <see cref="HandleTimeout" /> when <see cref="GetNextTimeout" /> says it is due.
/// </para>
/// <para>
/// Pass one complete datagram to <see cref="Handshake" /> or <see cref="Read" />, then pass the remaining bytes after <c>bytesConsumed</c> until the datagram is consumed.
/// Never join datagrams or pass a partial one: records never span datagrams, and a DTLS 1.3 record without a length field extends to the end of its datagram.
/// </para>
/// <para>
/// Once the engine fails, <see cref="GetNextTimeout" /> returns null and <see cref="HandleDatagramTooBig" /> has no effect.
/// After handshake completion, if the final handshake flight needs no further acknowledgment, a locally generated fatal alert replaces queued datagrams.
/// Otherwise it follows queued records that may carry the keys needed to decrypt it.
/// </para>
/// </remarks>
/// <param name="configuration">The client or server configuration whose settings the engine retains until disposal.</param>
/// <param name="options">Path options to copy, or null for the defaults.</param>
public sealed class DtlsEngine(DtlsConfiguration configuration, DtlsEngineOptions? options = null) : TlsEngineBase(configuration, ValidatedOptions(configuration, options))
{
	/// <summary>The largest datagram the engine writes.
	/// Lower it when path MTU discovery finds a smaller path, or raise it to probe (RFC 9147, Section 4.4).</summary>
	/// <remarks>Unanswered handshake retransmissions also back off below it on their own.</remarks>
	/// <exception cref="ArgumentOutOfRangeException">
	/// The value is below 256 or above 65507, or is less than 82 bytes more than the longest peer connection ID the engine writes or may switch to, which leaves no room for a 32-byte handshake fragment.
	/// </exception>
	public int DatagramMtu
	{
		get => Core.DatagramMtu;
		set => Core.DatagramMtu = value;
	}

	/// <summary>The negotiated DTLS version, or None until the handshake completes.</summary>
	public DtlsProtocols NegotiatedProtocol => (DtlsProtocols)Core.NegotiatedProtocol;

	/// <summary>The DTLS-SRTP profile the handshake negotiated (RFC 5764), or null when it negotiated none.</summary>
	public DtlsSrtpProfile? NegotiatedSrtpProfile => Core.NegotiatedSrtpProfile;

	/// <summary>Processes the handshake records of one datagram.
	/// Call with an empty source to start; a client queues its first flight.</summary>
	/// <remarks>Stops after a record that completes or suspends the handshake.
	/// On Complete, the unconsumed rest of the datagram belongs to <see cref="Read" />.</remarks>
	/// <returns>Complete; NeedMoreData when the datagram is used up first; or the status that suspends the handshake.</returns>
	public TlsEngineStatus Handshake(ReadOnlySpan<byte> source, out int bytesConsumed)
	{
		return Core.Handshake(source, out bytesConsumed);
	}

	/// <summary>Processes the records of one datagram and writes at most one application message.
	/// Requires a completed handshake.</summary>
	/// <remarks>Stops after a record that delivers a message or suspends the engine; call again with the unconsumed rest of the datagram.</remarks>
	/// <returns>
	/// Complete when it wrote a message, which may be empty; NeedMoreData when it consumed the whole source without one; DestinationTooSmall when the next message does not fit, leaving its record unconsumed; Closed once close_notify arrived; on a server, NeedsCertificateValidation when the answer to <see cref="TlsEngineBase.RequestClientCertificate" /> arrives.
	/// </returns>
	public TlsEngineStatus Read(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesConsumed, out int bytesWritten)
	{
		return Core.Read(source, destination, out bytesConsumed, out bytesWritten);
	}

	/// <summary>Protects one whole message as one record.
	/// Several records may share a datagram.</summary>
	/// <remarks>
	/// Drain and send pending datagrams before sending this record, then drain and send any output the write queues, including a DTLS 1.3 KeyUpdate at half the key's record limit (RFC 9147, Section 4.5.3).
	/// A record sent ahead of pending output may overtake a KeyUpdate that answers update_requested (RFC 9846, Section 4.7.3), or the final Finished, ahead of which the peer drops it (RFC 9147, Section 5.8.1).
	/// </remarks>
	/// <returns>Complete; DestinationTooSmall when the record does not fit; Closed after <see cref="Shutdown" />, and in DTLS 1.2 also once the peer closed.</returns>
	public TlsEngineStatus Write(ReadOnlySpan<byte> source, Span<byte> destination, out int bytesWritten)
	{
		return Core.Write(source, destination, out bytesWritten);
	}

	/// <summary>Writes close_notify.</summary>
	/// <remarks>
	/// <para>
	/// Sending close_notify ends ACKs, alerts, path responses and post-handshake transmissions, including retransmissions (RFC 9846, Section 6.1).
	/// An error read afterwards fails the engine without an alert.
	/// The read side stays open.
	/// </para>
	/// <para>
	/// In DTLS 1.3 the peer's close_notify likewise ends post-handshake messages, except the client's answers to CertificateRequests (RFC 9147, Section 5.10): those go out one at a time and stop at <see cref="DtlsEngineOptions.HandshakeTimeout" /> without failing the engine.
	/// </para>
	/// <para>
	/// During the handshake it abandons the handshake: it writes user_canceled and close_notify in one datagram and the engine fails with an <see cref="InvalidOperationException" />.
	/// It writes nothing when the peer has not heard from this side yet (a server without a ClientHello, or a client before its ClientHello was drained; RFC 9846, Section 4.2.2), but the engine fails all the same.
	/// </para>
	/// </remarks>
	/// <returns>Complete; DestinationTooSmall when the alerts do not fit; Closed when close_notify was already written or the handshake already abandoned.</returns>
	public TlsEngineStatus Shutdown(Span<byte> destination, out int bytesWritten)
	{
		return Core.Shutdown(destination, out bytesWritten);
	}

	/// <summary>Writes the next queued datagram: a handshake flight, retransmission, ACK or alert.</summary>
	/// <returns>Complete, with <paramref name="bytesWritten" /> 0 when nothing is queued; DestinationTooSmall when the next datagram does not fit.</returns>
	public TlsEngineStatus DrainPendingOutput(Span<byte> destination, out int bytesWritten)
	{
		return Core.DrainPendingOutput(destination, out bytesWritten);
	}

	/// <summary>Writes as many queued datagrams as fit, back to back, and the length of each, for sendmmsg or UDP GSO.</summary>
	/// <returns>DestinationTooSmall if output is pending and the first datagram or its length does not fit in the corresponding buffer.
	/// Otherwise Complete, even if <see cref="TlsEngineBase.HasPendingOutput" /> is still true.</returns>
	public TlsEngineStatus DrainPendingOutput(Span<byte> destination, Span<int> datagramLengths, out int datagramCount, out int bytesWritten)
	{
		return Core.DrainPendingOutput(destination, datagramLengths, out datagramCount, out bytesWritten);
	}

	/// <summary>Delay until HandleTimeout is due; zero when due, null when no timer is armed.</summary>
	public TimeSpan? GetNextTimeout()
	{
		return Core.GetNextTimeout();
	}

	/// <summary>Runs the timers that are due: sends a pending ACK, retransmits flights, releases old read keys, or fails the engine at a deadline.</summary>
	public void HandleTimeout()
	{
		Core.HandleTimeout();
	}

	/// <summary>Server, at NeedsConfiguration: continues with a DTLS server configuration that has a certificate.</summary>
	public void SetConfiguration(DtlsConfiguration configuration)
	{
		Core.SetConfiguration(configuration, nameof(configuration));
	}

	/// <summary>The connection ID the peer writes into records sent here, as negotiated in the handshake; empty unless negotiated.</summary>
	/// <remarks>Under DTLS 1.3 the peer may also write those that <see cref="DtlsEngineOptions.ConnectionIdGenerator" /> made later.</remarks>
	public ReadOnlyMemory<byte> LocalConnectionId => Core.LocalConnectionId;

	/// <summary>The connection ID written into outgoing records, or empty if the peer requested none.</summary>
	public ReadOnlyMemory<byte> PeerConnectionId => Core.PeerConnectionId;

	/// <summary>
	/// True when the last Handshake or Read call authenticated a record newer than every earlier one.
	/// Only then may a demultiplexer adopt the datagram's source as the peer address (RFC 9146, Section 6); checking that the new address receives is left to the caller.
	/// </summary>
	public bool CanUpdatePeerAddress => Core.CanUpdatePeerAddress;

	/// <summary>
	/// Selects the peer connection ID for traffic on a new path (RFC 9147, Sections 9 and 11).
	/// Call it before anything but a new-path challenge goes out over the new path.
	/// </summary>
	/// <remarks>
	/// After <see cref="PathResponded" /> for a challenge from <see cref="WriteNewPathChallenge(Span{byte}, out int)" /> that used a spare ID, the engine selects that ID.
	/// Otherwise it selects the oldest available spare (RFC 9147, Section 9).
	/// Every record written from then on carries the new ID, including the queued request for more spares.
	/// After a NewConnectionId with cid_immediate, the engine already writes one of its IDs, and the others replace all spares.
	/// </remarks>
	/// <returns>False, leaving the connection ID as it is, under DTLS 1.2 or when the peer gave no spare.</returns>
	public bool UseNewPeerConnectionId()
	{
		return Core.UseNewPeerConnectionId();
	}

	/// <summary>Reads the connection ID of the first record of a datagram, for demultiplexing.</summary>
	/// <param name="datagram">The datagram as received.</param>
	/// <param name="length">The length of the connection IDs this endpoint hands out; the wire format does not carry it.</param>
	/// <param name="connectionId">The connection ID, a slice of <paramref name="datagram" />; empty when the method returns false.</param>
	/// <returns>False when the first record carries no connection ID, such as a ClientHello.</returns>
	/// <exception cref="ArgumentOutOfRangeException"><paramref name="length" /> is zero or negative: an endpoint without connection IDs has nothing to route by.</exception>
	public static bool TryGetConnectionId(ReadOnlySpan<byte> datagram, int length, out ReadOnlySpan<byte> connectionId)
	{
		return EngineCore.TryGetConnectionId(datagram, length, out connectionId);
	}

	/// <summary>
	/// Reports an oversized outgoing datagram (for example, EMSGSIZE) and requeues unacknowledged flights with a handshake datagram limit of 548 bytes or <see cref="DatagramMtu" />, whichever is smaller (RFC 9147, Section 4.4).
	/// </summary>
	/// <remarks>
	/// Queued flight datagrams are repacked; queued ACKs, alerts and path_responses stay ahead of them, so drain again after the call.
	/// If the path refuses 548 bytes too, lower <see cref="DatagramMtu" /> and call this again.
	/// A call that would not shrink the records does nothing.
	/// The flights are sealed anew, so errors such as exhausted write keys fail the engine as in <see cref="Write" />.
	/// </remarks>
	public void HandleDatagramTooBig()
	{
		_ = Core.HandleDatagramTooBig();
	}

	/// <summary>True when both sides negotiated the return routability check (RFC 9853), with connection IDs; <see cref="WritePathChallenge" /> then checks an address.</summary>
	public bool CanCheckReturnRoutability => Core.CanCheckReturnRoutability;

	/// <summary>
	/// True when the last Read call processed the path_response to a challenge of ours: the address the challenge went to receives (RFC 9853, Section 5.1).
	/// <see cref="PathAnswerForNewPath" /> tells which kind of challenge it answers.
	/// </summary>
	public bool PathResponded => Core.PathResponded;

	/// <summary>True when the last Read call processed the path_drop to a challenge: the peer prefers another path than the one it took (RFC 9853, Section 5.2).</summary>
	public bool PathDropped => Core.PathDropped;

	/// <summary>
	/// True when the answer in <see cref="PathResponded" /> or <see cref="PathDropped" /> is to a challenge of <see cref="WriteNewPathChallenge(Span{byte}, out int)" />, false when to one of <see cref="WritePathChallenge" />.
	/// </summary>
	/// <remarks>
	/// An answer proves only the path its challenge went over, not the address its datagram came from, since an attacker can forward a copy (RFC 9853, Section 8.1.2).
	/// Only an answer to a new-path challenge, arriving from that address, shows that the new address receives.
	/// </remarks>
	public bool PathAnswerForNewPath => Core.PathAnswerForNewPath;

	/// <summary>True when the last Read call answered a path_challenge, whose answer belongs to the datagram's source (RFC 9853, Section 5.4).</summary>
	public bool PathChallenged => Core.PathChallenged;

	/// <summary>
	/// Whether the datagrams passed to Read come over the path this endpoint prefers; true by default.
	/// While it is false, a path_challenge is answered with path_drop rather than path_response (RFC 9853, Section 5.2).
	/// </summary>
	/// <remarks>
	/// A caller that moves to another path on its own sets it to false before passing datagrams from the old path to Read, and back to true for the new one.
	/// DtlsTransport and DtlsListener never move on their own.
	/// </remarks>
	public bool IsPreferredPath
	{
		get => Core.IsPreferredPath;
		set => Core.IsPreferredPath = value;
	}

	/// <summary>Writes a path_challenge with a fresh cookie, to send to the peer's current address, as the enhanced check does (RFC 9853, Section 5.2).</summary>
	/// <remarks>
	/// The answer shows in <see cref="PathResponded" /> or <see cref="PathDropped" />, with <see cref="PathAnswerForNewPath" /> false.
	/// The record carries the current connection ID.
	/// </remarks>
	/// <exception cref="InvalidOperationException">The return routability check was not negotiated.</exception>
	public TlsEngineStatus WritePathChallenge(Span<byte> destination, out int bytesWritten)
	{
		return Core.WritePathChallenge(destination, out bytesWritten);
	}

	/// <summary>Writes a path_challenge with a fresh cookie, to send to an address other than the peer's current one (RFC 9853, Section 5.1).</summary>
	/// <remarks>
	/// The answer shows with <see cref="PathAnswerForNewPath" /> true.
	/// Under DTLS 1.3 the record carries an unused spare connection ID, so that the two paths cannot be linked (RFC 9853, Section 9), or the current one when no spare is left; the engine then queues a request for more spares for the current address.
	/// Once the answer shows in <see cref="PathResponded" />, <see cref="UseNewPeerConnectionId" /> switches to the challenge's ID.
	/// </remarks>
	/// <exception cref="InvalidOperationException">The return routability check was not negotiated.</exception>
	public TlsEngineStatus WriteNewPathChallenge(Span<byte> destination, out int bytesWritten)
	{
		return Core.WriteNewPathChallenge(destination, out bytesWritten);
	}

	/// <summary>
	/// Writes a path_challenge with a fresh cookie, to send to an address other than the peer's current one, as another challenge to the same address when <paramref name="samePath" /> is true (RFC 9853, Section 5.3).
	/// </summary>
	/// <remarks>
	/// <paramref name="samePath" /> is true for another challenge to the address of the latest new-path challenge, even if its check ended, and false for another address.
	/// Repeated challenges cover packet loss on the probed path; each has its own cookie.
	/// A repeat carries the connection ID of the latest new-path challenge rather than another spare (RFC 9853, Section 9), unless the engine now writes that ID on its current path or a NewConnectionId with cid_immediate replaced it; then it is written as a first challenge.
	/// </remarks>
	/// <exception cref="InvalidOperationException">The return routability check was not negotiated.</exception>
	public TlsEngineStatus WriteNewPathChallenge(Span<byte> destination, bool samePath, out int bytesWritten)
	{
		return Core.WriteNewPathChallenge(destination, samePath, out bytesWritten);
	}

	/// <summary>
	/// Forgets the challenges awaiting an answer, so that a late answer is discarded.
	/// Call it when a check ends, as when its timer T expires (RFC 9853, Section 5.1).
	/// </summary>
	public void CancelPathChallenges()
	{
		Core.CancelPathChallenges();
	}

	/// <summary>Validates a snapshot of the path options before acquiring the configuration settings.</summary>
	private static DtlsEngineOptions ValidatedOptions(DtlsConfiguration configuration, DtlsEngineOptions? options)
	{
		ArgumentNullException.ThrowIfNull(configuration);
		DtlsEngineOptions snapshot = options?.Snapshot() ?? new DtlsEngineOptions();
		EngineCore.ValidateOptions(snapshot);
		return snapshot;
	}
}
