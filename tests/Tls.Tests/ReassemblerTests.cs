using System.Runtime.InteropServices;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests;

public class ReassemblerTests
{
	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Covers("9147-7-1")]
	[Covers("9147-7-2")]
	public async Task FragmentBeyondTheWindow_IsNotAcknowledgeable()
	{
		Reassembler reassembler = new(64 * 1024);

		Reassembler.ReassemblyOutcome outcome = reassembler.AddRecord(Fragment(HandshakeType.Finished, 40, new byte[12]), 3);

		// RFC 9147, Section 7: a record whose fragments were neither processed nor buffered must not be acknowledged.
		await Assert.That(outcome.Acknowledgeable).IsFalse();
		await Assert.That(reassembler.TryDequeue(out _)).IsFalse();
	}

	[Test]
	[Covers("9147-5.2-3")]
	public async Task NarrowedWindow_DropsTheFragmentsOfLaterMessages()
	{
		// A server's window before it takes a ClientHello: the next message alone.
		Reassembler reassembler = new(64 * 1024) { Window = 1 };

		Reassembler.ReassemblyOutcome later = reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 1, [1, 2, 3, 4]), 0);
		Reassembler.ReassemblyOutcome next = reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 0, [5, 6, 7, 8]), 0);

		await Assert.That(later.Acknowledgeable).IsFalse();
		await Assert.That(next.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message.Body is [5, 6, 7, 8]).IsTrue();
		await Assert.That(reassembler.TryDequeue(out _)).IsFalse();
	}

	[Test]
	[Covers("6347-4.2.3-5")]
	public async Task ProtectedFragment_ReplacesAMessageThatFragmentsOfAnyoneStarted()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 0, [1, 2, 3, 4]), 0, Reassembler.Origin.Anyone);
		byte[] half = new byte[8];
		byte[] record = Fragment(HandshakeType.Finished, 1, half, length: 16);
		// Unprotected fragments that the caller takes for anyone's, as after the peer protects its records.
		reassembler.AddRecord(Fragment(HandshakeType.Finished, 1, new byte[20]), 0, Reassembler.Origin.Anyone);

		reassembler.AddRecord(record, 2);
		reassembler.AddRecord(Fragment(HandshakeType.Finished, 1, half, length: 16, offset: 8), 2);

		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? first)).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? second)).IsTrue();
		await Assert.That(first?.Type).IsEqualTo(HandshakeType.ClientHello);
		await Assert.That(second?.Epoch).IsEqualTo(2UL);
		await Assert.That(second?.Body.Length).IsEqualTo(16);
	}

	[Test]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task MessageThatSpansUnprotectedAndProtectedRecords_IsRefusedWithUnexpectedMessage(bool unprotectedFirst)
	{
		Reassembler reassembler = new(64 * 1024);
		byte[] half = new byte[8];
		reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, half, length: 16), unprotectedFirst ? 0UL : 2UL);

		// The editor's copy of draft-ietf-tls-rfc9147bis, Section 4.5.2: the content of an unprotected record counts as the peer's, so the message spans a key change, which RFC 9846, Section 5.1 refuses with unexpected_message.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, half, length: 16, offset: 8), unprotectedFirst ? 2UL : 0UL)).Throws<AlertException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("6347-4.2.2-1")]
	[Covers("9147-5.2-1")]
	[Covers("9846-5.1-6")]
	public async Task RaisingTheMinimumEpoch_DropsUnprotectedMessagesThatMayBeAnyones()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1]), 0);
		// A fragment of a later message that the caller takes for anyone's.
		reassembler.AddRecord(Fragment(HandshakeType.Finished, 1, new byte[12]), 0, Reassembler.Origin.Anyone);
		reassembler.TryDequeue(out _);

		reassembler.RaiseMinimumEpoch(2);
		Reassembler.ReassemblyOutcome late = reassembler.AddRecord(Fragment(HandshakeType.Finished, 2, new byte[12]), 0);
		Reassembler.ReassemblyOutcome repeated = reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1]), 0);

		await Assert.That(reassembler.TryDequeue(out _)).IsFalse();
		await Assert.That(reassembler.BufferedBytes).IsEqualTo(0);
		await Assert.That(late.Acknowledgeable).IsFalse();
		await Assert.That(repeated.Retransmitted).IsTrue();
	}

	[Test]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task RaisingTheMinimumEpoch_RefusesALaterMessageOfTheOldEpochThatCounts(bool laterFirst)
	{
		Reassembler reassembler = new(64 * 1024);
		byte[] hello = Fragment(HandshakeType.ServerHello, 0, [1]);
		byte[] later = Fragment(HandshakeType.EncryptedExtensions, 1, [2], length: 4);
		reassembler.AddRecord(laterFirst ? [.. later, .. hello] : [.. hello, .. later], 0);
		reassembler.TryDequeue(out _);

		// RFC 9846, Section 5.1: the messages before a key change end with a record, so that a later one does not go on in the old epoch; the fragment beside the next expected message counts as the peer's, as the content of an unprotected record does until the peer protects its records.
		AlertException? failure = await Assert.That(() => reassembler.RaiseMinimumEpoch(2)).Throws<AlertException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	public async Task RaisingTheMinimumEpoch_RefusesALaterMessageOfTheOldEpochThatThePeerStarted_ThoughBytesOfAnyonesJoinedIt()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord([.. Fragment(HandshakeType.ServerHello, 0, [1]), .. Fragment(HandshakeType.EncryptedExtensions, 1, [2], length: 4)], 0);
		// Bytes of the same message from a record that the caller takes for anyone's.
		reassembler.AddRecord(Fragment(HandshakeType.EncryptedExtensions, 1, [3], length: 4, offset: 1), 0, Reassembler.Origin.Anyone);
		reassembler.TryDequeue(out _);

		// The peer's own fragment went on in the old epoch past the key change (RFC 9846, Section 5.1), which the bytes of anyone's that joined it do not excuse.
		AlertException? failure = await Assert.That(() => reassembler.RaiseMinimumEpoch(2)).Throws<AlertException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-4.2.1-1")]
	[Covers("9147-5.2-3")]
	public async Task RaisingTheMinimumEpoch_DropsALaterMessageThatAnUnprotectedRecordOfItsOwnStarted()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord(Fragment(HandshakeType.EncryptedExtensions, 1, [2], length: 4), 0);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1]), 0);
		reassembler.TryDequeue(out _);

		// A record that carries later messages alone may be anyone's, as the copies of another handshake's flight that come ahead of the answer: RFC 9147, Section 5.2 lets a message ahead of the next one be discarded, and Section 4.2.1 records of an earlier epoch, so it goes at the key change, and the message_seq stays for the peer's own message.
		reassembler.RaiseMinimumEpoch(2);
		int buffered = reassembler.BufferedBytes;
		reassembler.AddRecord(Fragment(HandshakeType.EncryptedExtensions, 1, [5, 6, 7, 8]), 2);

		await Assert.That(buffered).IsEqualTo(0);
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message is { Epoch: 2, Body: [5, 6, 7, 8] }).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Covers("9147-5.5-7")]
	[Arguments((byte)HandshakeType.ServerHello, 4)]
	[Arguments((byte)HandshakeType.Certificate, 3)]
	public async Task LaterMessageThatAnUnprotectedRecordOfItsOwnStarted_GivesWayToAFragmentThatCounts(byte type, int length)
	{
		Reassembler reassembler = new(64 * 1024);
		// Part of a message of another handshake ahead of the answer, at the message_seq of this one's Certificate: a ServerHello, as another numbering has, or a Certificate of the same length, whose bytes differ.
		reassembler.AddRecord(Fragment((HandshakeType)type, 1, [9, 9], length), 0);

		// The answer, the ServerHello and the Certificate in one record, whose fragments count as the peer's.
		Reassembler.ReassemblyOutcome answer = reassembler.AddRecord([.. Fragment(HandshakeType.ServerHello, 0, [5]), .. Fragment(HandshakeType.Certificate, 1, [1, 2, 3])], 0);

		await Assert.That(answer.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? hello) ? hello.Type : default).IsEqualTo(HandshakeType.ServerHello);
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? next) && next is { Type: HandshakeType.Certificate, Body: [1, 2, 3] }).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	public async Task FragmentInAnUnprotectedRecordOfItsOwn_IsDroppedWhenItDisagreesWithWhatArrived()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord([.. Fragment(HandshakeType.ServerHello, 0, [5], length: 2), .. Fragment(HandshakeType.Certificate, 1, [1, 2], length: 4)], 0);

		// A fragment of a later message under another type, alone in its record, as the copies of another handshake's flight send.
		Reassembler.ReassemblyOutcome other = reassembler.AddRecord(Fragment(HandshakeType.ServerKeyExchange, 1, [7, 7], length: 4, offset: 2), 0);
		reassembler.AddRecord([.. Fragment(HandshakeType.ServerHello, 0, [6], length: 2, offset: 1), .. Fragment(HandshakeType.Certificate, 1, [3, 4], length: 4, offset: 2)], 0);

		await Assert.That(other.Acknowledgeable).IsFalse();
		await Assert.That(reassembler.TryDequeue(out _)).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? next) && next is { Type: HandshakeType.Certificate, Body: [1, 2, 3, 4] }).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	public async Task WholeLaterMessageThatAnUnprotectedRecordOfItsOwnStarted_IsProvisionalWhenItComesNext()
	{
		Reassembler reassembler = new(64 * 1024);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 1, [2]), 0);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1]), 0);
		reassembler.TryDequeue(out _);

		bool whole = reassembler.TryPeek(out HandshakeMessage? offered);
		reassembler.DropNext();
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 1, [3]), 0);

		// The caller drops it when the handshake does not take it then, and the peer's own message of that message_seq still comes.
		await Assert.That(whole).IsTrue();
		await Assert.That(offered is { Type: HandshakeType.ServerHello, Epoch: 0, Provisional: true }).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? next) ? next.Type : default).IsEqualTo(HandshakeType.Certificate);
	}

	[Test]
	[Covers("9846-4-2")]
	[Arguments(false)]
	[Arguments(true)]
	public async Task WholeLaterMessageThatCounts_IsNotProvisional(bool protectedRecord)
	{
		Reassembler reassembler = new(64 * 1024);
		byte[] hello = Fragment(HandshakeType.ServerHello, 0, [1]);
		byte[] later = Fragment(HandshakeType.ServerHello, 1, [2]);
		if (protectedRecord)
		{
			reassembler.AddRecord(later, 2);
			reassembler.AddRecord(hello, 2);
		}
		else
		{
			reassembler.AddRecord([.. hello, .. later], 0);
		}

		reassembler.TryDequeue(out _);

		// A message that a protected fragment, or one beside the next expected message, started counts as the peer's: it goes to the handshake, which refuses one that it does not take with unexpected_message (RFC 9846, Section 4).
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? next) ? (next.Type, next.Provisional) : default).IsEqualTo((HandshakeType.ServerHello, false));
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-2")]
	[Covers("9147-7-1")]
	public async Task FragmentsBeyondTheBudget_AreNeitherBufferedNorAcknowledged()
	{
		// The messages after the next expected one may hold one message of the largest size between them.
		Reassembler reassembler = new(1000);
		byte[] part = new byte[600];

		Reassembler.ReassemblyOutcome first = reassembler.AddRecord(Fragment(HandshakeType.Certificate, 1, part, length: 1000), 2);
		Reassembler.ReassemblyOutcome second = reassembler.AddRecord(Fragment(HandshakeType.CertificateVerify, 2, part, length: 1000), 2);
		Reassembler.ReassemblyOutcome next = reassembler.AddRecord(Fragment(HandshakeType.EncryptedExtensions, 0, part, length: 1000), 2);

		// RFC 9147, Section 11: buffering is bounded; RFC 9147, Section 7: what is not buffered is not acknowledged.
		await Assert.That(first.Acknowledgeable && next.Acknowledgeable).IsTrue();
		await Assert.That(second.Acknowledgeable).IsFalse();
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task LaterMessages_LeaveRoomForTheNextExpectedOne()
	{
		Reassembler reassembler = new(1000);
		// Fragments of later messages, which anyone can forge in the clear, take all the room they get.
		for (ushort sequence = 1; sequence < Reassembler.DefaultWindow; ++sequence)
		{
			reassembler.AddRecord(Fragment(HandshakeType.Finished, sequence, new byte[500], length: 1000), 0);
		}

		Reassembler.ReassemblyOutcome first = reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, new byte[500], length: 1000), 0);
		Reassembler.ReassemblyOutcome second = reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, new byte[500], length: 1000, offset: 500), 0);

		// RFC 9147, Section 5.5: the fragments of the next expected message are buffered until it is whole.
		await Assert.That(first.Acknowledgeable && second.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) ? message.Type : default).IsEqualTo(HandshakeType.ServerHello);
	}

	[Test]
	[Covers("6347-4.2.3-6")]
	[Covers("9147-5.5-4")]
	public async Task OverlappingFragments_TakeOnlyTheirNewBytes()
	{
		Reassembler reassembler = new(4096);
		Reassembler whole = new(4096);
		// Fragments of a later message that the peer sent again with other boundaries, as after a smaller MTU.
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 1, new byte[2048], length: 4096), 2);
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 1, new byte[2048], length: 4096, offset: 1024), 2);
		whole.AddRecord(Fragment(HandshakeType.Certificate, 1, new byte[3072], length: 4096), 2);

		// The message holds 3 of its 4 chunks, so a later message of less than a chunk fits in the share of one message of the largest size.
		Reassembler.ReassemblyOutcome later = reassembler.AddRecord(Fragment(HandshakeType.CertificateVerify, 2, new byte[900], length: 900), 2);

		await Assert.That(later.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.BufferedBytes).IsEqualTo(whole.BufferedBytes + Reassembler.MemoryFor(900));
	}

	[Test]
	public async Task ClaimedLengths_TakeNoMemoryBeforeTheirBytesArrive()
	{
		// One byte of each of 16 messages that claim 64 KiB apiece.
		Reassembler reassembler = new(64 * 1024);
		byte[] record = [.. Enumerable.Range(0, 16).SelectMany(sequence => Fragment(HandshakeType.Certificate, (ushort)sequence, [1], length: 64 * 1024))];

		long before = GC.GetAllocatedBytesForCurrentThread();
		reassembler.AddRecord(record, 2);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		// RFC 9147, Section 11: a few hundred bytes must not commit a megabyte.
		await Assert.That(allocated).IsLessThan(64 * 1024);
	}

	[Test]
	[Covers("9846-5.1-5")]
	[Covers("9846-5.1-6")]
	[Covers("9846-5.1-7")]
	public async Task MessageSpanningAKeyChange_IsRefusedWithUnexpectedMessage()
	{
		Reassembler reassembler = new(64 * 1024);
		byte[] half = new byte[8];
		reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, half, length: 16), 2);

		// RFC 9846, Section 5.1: a handshake message must not span a key change.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, half, length: 16, offset: 8), 3)).Throws<AlertException>();
		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.UnexpectedMessage);
	}

	[Test]
	public async Task EmptyFragments_AreAcknowledgeableAndShowNoGap()
	{
		Reassembler reassembler = new(64 * 1024);

		// Empty fragments at the start and at the end of a message, before its bytes.
		Reassembler.ReassemblyOutcome start = reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, [], length: 12), 2);
		Reassembler.ReassemblyOutcome end = reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, [], length: 12, offset: 12), 2);
		Reassembler.ReassemblyOutcome body = reassembler.AddRecord(Fragment(HandshakeType.Finished, 0, new byte[12]), 2);

		// RFC 9147, Section 7: a record whose fragments were buffered is acknowledged; an empty one carries nothing that a gap would hide, so it asks for no ACK at once (Section 7.1).
		await Assert.That(start.Acknowledgeable && end.Acknowledgeable && body.Acknowledgeable).IsTrue();
		await Assert.That(start.OutOfOrder || end.OutOfOrder || body.OutOfOrder).IsFalse();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message.Body.Length is 12).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.3-6")]
	[Covers("9147-5.5-4")]
	public async Task OverlappingFragmentsWithTheSameBytes_MakeUpTheMessage()
	{
		Reassembler reassembler = new(1000);

		// The peer sends the message again in smaller fragments, as after a smaller MTU, which overlap those that arrived (RFC 9147, Section 5.5).
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 0, [1, 2, 3, 4], length: 8), 2);
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 0, [3, 4, 5, 6], length: 8, offset: 2), 2);
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 0, [6, 7, 8], length: 8, offset: 5), 2);

		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message.Body is [1, 2, 3, 4, 5, 6, 7, 8]).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-6")]
	[Covers("9147-5.5-7")]
	public async Task ProtectedFragmentThatChangesAByte_IsRefusedWithIllegalParameter()
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.Certificate, 0, [1, 2, 3, 4], length: 8), 2);

		// RFC 9147, Section 5.5 requires identical bytes on retransmission and recommends illegal_parameter if a receiver detects a mismatch.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(Fragment(HandshakeType.Certificate, 0, [3, 9, 5, 6], length: 8, offset: 2), 2)).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.5-6")]
	[Covers("9147-5.5-7")]
	public async Task UnprotectedFragmentThatChangesAByte_IsRefusedWithIllegalParameter()
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1, 2, 3, 4], length: 6), 0);

		// The editor's copy of draft-ietf-tls-rfc9147bis, Section 4.5.2: the content of an unprotected record of the handshake counts as the peer's, so a changed byte is refused as RFC 9147, Section 5.5 says, as it is in a protected record.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [9, 5, 6], length: 6, offset: 3), 0)).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("9147-5.5-6")]
	[Covers("9147-5.2-1")]
	public async Task ChangedFragmentOfAProcessedMessage_IsARetransmission()
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1, 2, 3, 4]), 0);
		reassembler.TryDequeue(out _);

		// RFC 9147, Section 5.2: a fragment of a message that was processed is discarded as a retransmission, whose bytes are no longer kept to compare.
		Reassembler.ReassemblyOutcome changed = reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [9, 9], length: 4, offset: 2), 0);

		await Assert.That(changed.Retransmitted && changed.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out _)).IsFalse();
	}

	[Test]
	[Covers("9147-5.5-7")]
	public async Task FragmentOfAMessageThatThePeerMayStartOverThatChangesAByte_IsDropped()
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 0, [1, 2, 3, 4], length: 6), 0, Reassembler.Origin.PeerStartingOver);

		// A fragment of a message that the peer may start over with other bytes, as a ClientHello before a server accepts one, is dropped instead, and the bytes that came first are kept.
		Reassembler.ReassemblyOutcome changed = reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 0, [9, 5, 6], length: 6, offset: 3), 0, Reassembler.Origin.PeerStartingOver);
		Reassembler.ReassemblyOutcome rest = reassembler.AddRecord(Fragment(HandshakeType.ClientHello, 0, [4, 5, 6], length: 6, offset: 3), 0, Reassembler.Origin.PeerStartingOver);

		// The message still counts as the peer's once whole, so that an error in it ends the handshake.
		await Assert.That(changed.Acknowledgeable).IsFalse();
		await Assert.That(rest.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message)).IsTrue();
		await Assert.That(message?.Body ?? []).IsSequenceEqualTo((byte[])[1, 2, 3, 4, 5, 6]);
		await Assert.That(message?.Provisional).IsFalse();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	[Covers("9147-5.5-7")]
	public async Task BytesThatMayBeAnyones_MakeAMessageThatThePeerStartedProvisional()
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 0, [1, 2], length: 6), 0);
		// Anyone's bytes beside those of the peer, as an unprotected fragment that comes once the peer protects its records, and a fragment of anyone's that brings no byte that had not arrived.
		reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 0, [9, 9], length: 6, offset: 2), 0, Reassembler.Origin.Anyone);
		Reassembler.ReassemblyOutcome same = reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 0, [1, 2], length: 6), 0, Reassembler.Origin.Anyone);
		bool wholeBefore = reassembler.TryPeek(out _);

		// The peer's own fragment that disagrees with those bytes replaces the message rather than end the handshake, and the bytes of anyone's that complete a message have it taken only as the handshake takes it as it is.
		Reassembler.ReassemblyOutcome replaced = reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 0, [1, 2, 3, 4], length: 6), 0);
		reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 0, [5, 6], length: 6, offset: 4), 0, Reassembler.Origin.Anyone);

		await Assert.That(same.Acknowledgeable).IsTrue();
		await Assert.That(wholeBefore).IsFalse();
		await Assert.That(replaced.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryPeek(out HandshakeMessage? message)).IsTrue();
		await Assert.That(message?.Body ?? []).IsSequenceEqualTo((byte[])[1, 2, 3, 4, 5, 6]);
		await Assert.That(message?.Provisional).IsTrue();
	}

	[Test]
	[Covers("6347-4.2.2-3")]
	[Covers("9147-5.2-3")]
	public async Task PeekedMessage_StaysExpectedUntilItIsTakenOrDropped()
	{
		Reassembler reassembler = new(1000);
		reassembler.Reset(4);
		reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 4, [1, 2, 3]), 0, Reassembler.Origin.Anyone);

		bool peeked = reassembler.TryPeek(out HandshakeMessage? first);
		bool again = reassembler.TryPeek(out _);
		reassembler.DropNext();
		int afterDrop = reassembler.NextSequence;
		reassembler.AddRecord(Fragment(HandshakeType.NewSessionTicket, 4, [4, 5, 6]), 0);
		bool taken = reassembler.TryPeek(out HandshakeMessage? second);
		reassembler.Advance();

		// A message that the handshake does not take as it is goes, and its message_seq stays expected, for the peer's own message, which counts.
		await Assert.That(peeked && again).IsTrue();
		await Assert.That(first?.Provisional).IsTrue();
		await Assert.That(afterDrop).IsEqualTo(4);
		await Assert.That(taken).IsTrue();
		await Assert.That(second?.Provisional).IsFalse();
		await Assert.That(second?.Body ?? []).IsSequenceEqualTo((byte[])[4, 5, 6]);
		await Assert.That(reassembler.NextSequence).IsEqualTo(5);
		await Assert.That(reassembler.BufferedBytes).IsEqualTo(0);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[Arguments((byte)HandshakeType.HelloVerifyRequest, 6)]
	[Arguments((byte)HandshakeType.ServerHello, 7)]
	public async Task UnprotectedFragmentsThatDisagreeOnTheHeader_AreRefusedWithIllegalParameter(byte type, int length)
	{
		Reassembler reassembler = new(1000);
		reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, [1, 2, 3], length: 6), 0);

		// Another type or another length for the same message_seq.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(Fragment((HandshakeType)type, 0, [4, 5, 6], length, offset: 3), 0)).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.IllegalParameter);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[MethodDataSource(nameof(MalformedRecords))]
	public async Task MalformedUnprotectedRecord_IsRefusedWithDecodeError(byte[] record)
	{
		Reassembler reassembler = new(64 * 1024);

		// The editor's copy of draft-ietf-tls-rfc9147bis, Section 4.5.2: an unprotected record of the handshake that decodes as a record counts as the peer's, so a fragment in it that does not decode is the peer's error.
		AlertException? failure = await Assert.That(() => reassembler.AddRecord(record, 0)).Throws<AlertException>();

		await Assert.That(failure?.Alert).IsEqualTo(TlsAlertDescription.DecodeError);
	}

	[Test]
	[Covers("6347-4.1.2.7-1")]
	[Covers("9147-4.5.2-1")]
	[MethodDataSource(nameof(MalformedRecords))]
	public async Task MalformedRecordThatMayBeAnyones_IsDroppedWithoutAnAlert(byte[] record)
	{
		Reassembler reassembler = new(64 * 1024);

		Reassembler.ReassemblyOutcome outcome = reassembler.AddRecord(record, 0, Reassembler.Origin.Anyone);

		await Assert.That(outcome.Acknowledgeable).IsFalse();
		await Assert.That(reassembler.BufferedBytes).IsEqualTo(0);
	}

	/// <summary>
	/// Malformed handshake records with a truncated header, a truncated fragment body, or a fragment extending beyond its message.
	/// </summary>
	public static IEnumerable<Func<byte[]>> MalformedRecords()
	{
		yield return () => [(byte)HandshakeType.ServerHello, 0];
		yield return () => [(byte)HandshakeType.ServerHello, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2];
		yield return () => [(byte)HandshakeType.Finished, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2];
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task SparseOneByteFragmentsOfTheNextMessage_HoldNoMoreThanTheWholeMessage()
	{
		const int size = 16 * 1024;
		byte[] body = Body(size);
		Reassembler reassembler = new(size);
		// One byte in every two, which leaves a gap after each, as a forger would send them to make the most of what it sends.
		List<byte[]> sparse = SparseRecords(0, body);
		List<byte[]> repeated = Records(HandshakeType.Certificate, 0, body, Chop(size, 1000));
		// The first run on a thread may load types and compile code, which allocates too, so the measured run is a second one.
		AddRecords(new Reassembler(size), sparse, 2);

		long before = GC.GetAllocatedBytesForCurrentThread();
		AddRecords(reassembler, sparse, 2);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
		int dropped = AddRecords(reassembler, repeated, 2);

		// RFC 9147, Section 11: half the bytes, one at a time, must not take more memory than the whole message; RFC 9147, Section 5.5: the fragments of the next expected message are kept, so the repeated message completes it.
		await Assert.That(allocated).IsLessThan(Reassembler.MemoryFor(size) * 9L / 8 + AllocationMeasurement.CollectionSlack);
		await Assert.That(reassembler.BufferedBytes).IsEqualTo(Reassembler.MemoryFor(size));
		await Assert.That(dropped).IsEqualTo(0);
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message.Body.AsSpan().SequenceEqual(body)).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task SparseOneByteFragmentsOfLaterMessages_ShareTheMemoryOfOneMessage()
	{
		const int size = 16 * 1024;
		byte[] body = Body(size);
		Reassembler reassembler = new(size);
		// Forged fragments of three later messages, one byte in every two.
		List<byte[]> forged = [];
		for (ushort sequence = 1; sequence <= 3; ++sequence)
		{
			forged.AddRange(SparseRecords(sequence, body));
		}

		// The first run on a thread may load types and compile code, which allocates too, so the measured run is a second one.
		AddRecords(new Reassembler(size), forged, 0);

		long before = GC.GetAllocatedBytesForCurrentThread();
		int dropped = AddRecords(reassembler, forged, 0);
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
		bool nextAcknowledgeable = reassembler.AddRecord(Fragment(HandshakeType.ServerHello, 0, body), 0).Acknowledgeable;

		// RFC 9147, Section 11: the later messages share the memory of one message of the largest size; RFC 9147, Section 7: what is not buffered is not acknowledged; RFC 9147, Section 5.5: the next expected message still has its room.
		await Assert.That(allocated).IsLessThan(Reassembler.MemoryFor(size) * 9L / 8 + AllocationMeasurement.CollectionSlack);
		await Assert.That(dropped).IsGreaterThan(0);
		await Assert.That(nextAcknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) ? message.Type : default).IsEqualTo(HandshakeType.ServerHello);
	}

	[Test]
	[Covers("9147-5.5-3")]
	public async Task LaterMessageOfTheLargestSize_IsBufferedWhole()
	{
		const int size = 64 * 1024;
		byte[] body = Body(size);
		Reassembler reassembler = new(size);
		// The record of the next message is lost, and the later one arrives in fragments for a small MTU that do not line up with the chunks.
		List<byte[]> later = Records(HandshakeType.Certificate, 1, body, Chop(size, 500), fragmentsPerRecord: 1);

		int dropped = AddRecords(reassembler, later, 2);
		reassembler.AddRecord(Fragment(HandshakeType.EncryptedExtensions, 0, new byte[100]), 2);

		// RFC 9147, Section 5.2: a message of any size up to the limit is queued until the ones before it arrive.
		await Assert.That(dropped).IsEqualTo(0);
		await Assert.That(reassembler.TryDequeue(out _)).IsTrue();
		await Assert.That(reassembler.TryDequeue(out HandshakeMessage? message) && message.Body.AsSpan().SequenceEqual(body)).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-3")]
	[Covers("9147-5.5-4")]
	public async Task ShuffledFragmentsWithLossesAndOverlappingRetransmissions_MakeUpTheFlight()
	{
		Reassembler reassembler = new(64 * 1024);
		byte[][] bodies = [Body(300), Body(5000), Body(20000), Body(1234)];
		Random random = new(9147);
		// Every fourth record of the reordered 1000-byte fragments is lost.
		List<byte[]> first = [.. bodies.SelectMany((body, sequence) => Records(HandshakeType.Certificate, (ushort)sequence, body, Chop(body.Length, 1000), fragmentsPerRecord: 1))];
		random.Shuffle(CollectionsMarshal.AsSpan(first));
		// The retransmission uses reordered 700-byte fragments after the MTU shrinks.
		List<byte[]> second = [.. bodies.SelectMany((body, sequence) => Records(HandshakeType.Certificate, (ushort)sequence, body, Chop(body.Length, 700), fragmentsPerRecord: 1))];
		random.Shuffle(CollectionsMarshal.AsSpan(second));

		bool acknowledgeable = true;
		List<HandshakeMessage> messages = [];
		foreach (byte[] record in first.Where((_, index) => index % 4 is not 3).Concat(second))
		{
			acknowledgeable &= reassembler.AddRecord(record, 2).Acknowledgeable;
			while (reassembler.TryDequeue(out HandshakeMessage? message))
			{
				messages.Add(message);
			}
		}

		// RFC 9147, Section 5.5: overlapping fragment ranges, in any order, make up each message.
		await Assert.That(acknowledgeable).IsTrue();
		await Assert.That(messages).Count().IsEqualTo(bodies.Length);
		for (int index = 0; index < bodies.Length; ++index)
		{
			await Assert.That(messages[index].Body).IsSequenceEqualTo(bodies[index]);
		}

		await Assert.That(reassembler.BufferedBytes).IsEqualTo(0);
	}

	[Test]
	[Covers("6347-4.2.2-1")]
	[Covers("9147-5.2-1")]
	public async Task FragmentsAfterTheLastMessageSeq_BelongToProcessedMessages()
	{
		Reassembler reassembler = new(1000);
		reassembler.Reset(ushort.MaxValue);
		reassembler.AddRecord(Fragment(HandshakeType.KeyUpdate, ushort.MaxValue, [0]), 3);
		reassembler.TryDequeue(out _);

		Reassembler.ReassemblyOutcome repeated = reassembler.AddRecord(Fragment(HandshakeType.KeyUpdate, ushort.MaxValue, [0]), 3);
		Reassembler.ReassemblyOutcome wrapped = reassembler.AddRecord(Fragment(HandshakeType.KeyUpdate, 0, [0]), 3);

		// Erratum 8048 to RFC 9147, Section 5.2: message_seq does not wrap, so 0 is not a new message, and the last one is still acknowledged.
		await Assert.That(repeated.Retransmitted && repeated.Acknowledgeable).IsTrue();
		await Assert.That(wrapped.Retransmitted && wrapped.Acknowledgeable).IsTrue();
		await Assert.That(reassembler.TryDequeue(out _)).IsFalse();
	}

	private static byte[] Body(int length)
	{
		byte[] body = new byte[length];
		for (int index = 0; index < length; ++index)
		{
			body[index] = (byte)(index * 7 + index / 251);
		}

		return body;
	}

	private static int AddRecords(Reassembler reassembler, List<byte[]> records, ulong epoch)
	{
		int dropped = 0;
		foreach (byte[] record in records)
		{
			if (!reassembler.AddRecord(record, epoch).Acknowledgeable)
			{
				++dropped;
			}
		}

		return dropped;
	}

	private static List<byte[]> SparseRecords(ushort sequence, byte[] body)
	{
		return Records(HandshakeType.Certificate, sequence, body, Enumerable.Range(0, body.Length / 2).Select(static index => (index * 2, 1)));
	}

	private static IEnumerable<(int Offset, int Count)> Chop(int length, int size)
	{
		for (int offset = 0; offset < length; offset += size)
		{
			yield return (offset, Math.Min(size, length - offset));
		}
	}

	/// <summary>Records of the given fragments of a message, up to <paramref name="fragmentsPerRecord" /> fragments each.</summary>
	private static List<byte[]> Records(HandshakeType type, ushort sequence, byte[] body, IEnumerable<(int Offset, int Count)> fragments, int fragmentsPerRecord = 1000)
	{
		List<byte[]> records = [];
		foreach ((int Offset, int Count)[] chunk in fragments.Chunk(fragmentsPerRecord))
		{
			byte[] record = new byte[chunk.Sum(static part => HandshakeMessage.HeaderSize + part.Count)];
			Span<byte> remaining = record;
			foreach ((int offset, int count) in chunk)
			{
				HandshakeMessage.WriteHeader(remaining, type, body.Length, sequence, offset, count);
				body.AsSpan(offset, count).CopyTo(remaining.Slice(HandshakeMessage.HeaderSize));
				remaining = remaining.Slice(HandshakeMessage.HeaderSize + count);
			}

			records.Add(record);
		}

		return records;
	}

	private static byte[] Fragment(HandshakeType type, ushort sequence, ReadOnlySpan<byte> body, int? length = null, int offset = 0)
	{
		byte[] record = new byte[HandshakeMessage.HeaderSize + body.Length];
		HandshakeMessage.WriteHeader(record, type, length ?? body.Length, sequence, offset, body.Length);
		body.CopyTo(record.AsSpan(HandshakeMessage.HeaderSize));
		return record;
	}
}
