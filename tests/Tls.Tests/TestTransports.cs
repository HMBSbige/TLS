using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Tls.Connections;
using Tls.Engine;
using Tls.Protocol;
using Tls.Records;

namespace Tls.Tests;

/// <summary>Drops the datagram sent at a zero-based position.</summary>
internal sealed class DropNthSendTransport(IDatagramTransport inner, int index) : IDatagramTransport
{
	private int _sendCount;

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return Interlocked.Increment(ref _sendCount) - 1 == index ? ValueTask.CompletedTask : inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>Fails the next send once told to, as an inner transport that refuses one datagram.</summary>
internal sealed class FailNextSendTransport(IDatagramTransport inner) : IDatagramTransport
{
	private SendFailure? _failure;

	/// <summary>
	/// Has the next send, or with <paramref name="matches" /> the next matching one, run <paramref name="atFailure" /> and throw <paramref name="failure" />.
	/// </summary>
	public void FailNextSend(Exception failure, Action? atFailure = null, Func<ReadOnlyMemory<byte>, bool>? matches = null)
	{
		Volatile.Write(ref _failure, new SendFailure(failure, atFailure, matches));
	}

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		if (Volatile.Read(ref _failure) is not { } failure || failure.Matches?.Invoke(datagram) is false || Interlocked.CompareExchange(ref _failure, null, failure) != failure)
		{
			return inner.SendAsync(datagram, cancellationToken);
		}

		failure.AtFailure?.Invoke();
		return ValueTask.FromException(failure.Exception);
	}

	private sealed record SendFailure(Exception Exception, Action? AtFailure, Func<ReadOnlyMemory<byte>, bool>? Matches);
}

/// <summary>
/// Holds the next call once armed until its token is canceled and ends it as canceled, while a second handler on the token blocks until released or 30 seconds pass, as a transport whose cleanup at a cancellation goes on after the call ended.
/// </summary>
internal sealed class SlowCancellation(ManualResetEventSlim release)
{
	private int _armed;

	public TaskCompletionSource Held { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

	/// <summary>Completes once the blocking handler runs, after the held call ended.</summary>
	public TaskCompletionSource Blocking { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

	public void Arm()
	{
		Volatile.Write(ref _armed, 1);
	}

	/// <summary>Whether the asking call is the one to hold, which disarms.</summary>
	public bool TakeArmed()
	{
		return Interlocked.Exchange(ref _armed, 0) is 1;
	}

	public async Task HoldAsync(CancellationToken cancellationToken)
	{
		TaskCompletionSource ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
		// Cancellation invokes callbacks in reverse registration order, so the held call ends before this handler blocks.
		// Disposing this registration would wait for the blocking handler.
		_ = cancellationToken.UnsafeRegister(_ =>
		{
			Blocking.TrySetResult();
			release.Wait(TimeSpan.FromSeconds(30));
		}, null);
		using CancellationTokenRegistration ending = cancellationToken.UnsafeRegister(_ => ended.TrySetCanceled(cancellationToken), null);
		Held.TrySetResult();
		await ended.Task;
	}
}

/// <summary>Holds the next send, or the next receive, once armed, as <see cref="SlowCancellation" /> does.</summary>
internal sealed class SlowCancellationTransport(IDatagramTransport inner, ManualResetEventSlim release) : IDatagramTransport
{
	public SlowCancellation Sends { get; } = new(release);

	public SlowCancellation Receives { get; } = new(release);

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		if (Receives.TakeArmed())
		{
			await Receives.HoldAsync(cancellationToken);
		}

		return await inner.ReceiveAsync(buffer, cancellationToken);
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		if (Sends.TakeArmed())
		{
			await Sends.HoldAsync(cancellationToken);
		}

		await inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>Holds back or drops the next datagram once told to, as a network that reorders or loses it; sends return at once either way.</summary>
internal sealed class ReorderingTransport(IDatagramTransport inner) : IDatagramTransport
{
	private readonly Lock _sync = new();
	private readonly List<byte[]> _held = [];
	private bool _holdNext;
	private bool _dropNext;
	private int _dropped;

	public int Held
	{
		get
		{
			lock (_sync)
			{
				return _held.Count;
			}
		}
	}

	public int Dropped => Volatile.Read(ref _dropped);

	public void HoldNextSend()
	{
		lock (_sync)
		{
			_holdNext = true;
		}
	}

	public void DropNextSend()
	{
		lock (_sync)
		{
			_dropNext = true;
		}
	}

	/// <summary>Sends the held datagrams in order.</summary>
	public async Task ReleaseAsync(CancellationToken cancellationToken)
	{
		byte[][] held;
		lock (_sync)
		{
			held = [.. _held];
			_held.Clear();
		}

		foreach (byte[] datagram in held)
		{
			await inner.SendAsync(datagram, cancellationToken);
		}
	}

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		lock (_sync)
		{
			if (_dropNext)
			{
				_dropNext = false;
				Interlocked.Increment(ref _dropped);
				return ValueTask.CompletedTask;
			}

			if (_holdNext)
			{
				_holdNext = false;
				_held.Add(datagram.ToArray());
				return ValueTask.CompletedTask;
			}
		}

		return inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>Refuses datagrams longer than a path MTU as a socket does, with MessageSize.</summary>
internal sealed class PathMtuTransport(IDatagramTransport inner, int pathMtu) : IDatagramTransport
{
	/// <summary>The path MTU, which a test may lower once the connection is up.</summary>
	public int PathMtu { get; set; } = pathMtu;

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return datagram.Length > PathMtu ? throw new SocketException((int)SocketError.MessageSize) : inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>A transport that sees where each datagram comes from and sends to any address, as a socket that many peers share.</summary>
internal interface IAddressedTransport : IDatagramTransport
{
	SocketAddress Peer { get; }

	SocketAddress? LastSender { get; }

	void Adopt(SocketAddress address);

	ValueTask SendToAsync(ReadOnlyMemory<byte> datagram, SocketAddress address, CancellationToken cancellationToken);
}

/// <summary>A DtlsTransport path over an <see cref="IAddressedTransport" />, so that the connection can follow its peer to a new address, as one of a DtlsListener does.</summary>
internal sealed class AddressedPath(IAddressedTransport transport) : DatagramPath
{
	private readonly byte[] _buffer = new byte[MaxDatagramSize];
	private int _length;

	public override ReadOnlyMemory<byte> Datagram => _buffer.AsMemory(0, _length);

	public override SocketAddress? Sender => transport.LastSender;

	public override SocketAddress Peer => transport.Peer;

	public override async ValueTask<int> ReceiveAsync(CancellationToken cancellationToken)
	{
		_length = 0;
		int length = await transport.ReceiveAsync(_buffer, cancellationToken);
		_length = Math.Max(length, 0);
		return length;
	}

	public override ValueTask SendAsync(ReadOnlyMemory<byte> datagram, SocketAddress? destination, CancellationToken cancellationToken)
	{
		return destination is null ? transport.SendAsync(datagram, cancellationToken) : transport.SendToAsync(datagram, destination, cancellationToken);
	}

	public override void Adopt(SocketAddress address)
	{
		transport.Adopt(address);
	}
}

/// <summary>Reports each datagram as coming from where the test says, and can refuse sends to an address.</summary>
internal sealed class TrackingTransport(IDatagramTransport inner, SocketAddress peer) : IAddressedTransport
{
	private int _refused;

	public SocketAddress Peer { get; private set; } = peer;

	public SocketAddress? LastSender { get; private set; }

	public SocketAddress NextSender { get; set; } = peer;

	/// <summary>Sends to this address fail with <see cref="Refusal" />.</summary>
	public SocketAddress? RefusedDestination { get; set; }

	/// <summary>MessageSize by default, as over a path with a smaller MTU.</summary>
	public SocketError Refusal { get; set; } = SocketError.MessageSize;

	/// <summary>The sends to <see cref="RefusedDestination" /> so far.</summary>
	public int Refused => Volatile.Read(ref _refused);

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		int length = await inner.ReceiveAsync(buffer, cancellationToken);
		LastSender = NextSender;
		return length;
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return SendToAsync(datagram, Peer, cancellationToken);
	}

	public void Adopt(SocketAddress address)
	{
		Peer = address;
	}

	public ValueTask SendToAsync(ReadOnlyMemory<byte> datagram, SocketAddress address, CancellationToken cancellationToken)
	{
		if (address.Equals(RefusedDestination))
		{
			Interlocked.Increment(ref _refused);
			throw new SocketException((int)Refusal);
		}

		return inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>Receives for the test transports over a UdpClient.</summary>
/// <remarks>
/// Windows can report a canceled receive as SocketException(OperationAborted), which DtlsTransport ignores as it does any failure of a receive it canceled; one without cancellation becomes an IOException with the receive and socket state for diagnosis.
/// </remarks>
internal static class UdpReceiver
{
	public static async ValueTask<UdpReceiveResult> ReceiveAsync(UdpClient udp, CancellationToken cancellationToken, Func<string>? describeOwner = null)
	{
		long started = Stopwatch.GetTimestamp();
		int startingThread = Environment.CurrentManagedThreadId;
		bool startedOnPool = Thread.CurrentThread.IsThreadPoolThread;
		try
		{
			return await udp.ReceiveAsync(cancellationToken);
		}
		catch (SocketException exception) when (exception.SocketErrorCode is SocketError.OperationAborted && !cancellationToken.IsCancellationRequested)
		{
			string socket = udp.Client is { SafeHandle.IsClosed: false } open ? $"open on {open.LocalEndPoint}" : "closed";
			string owner = describeOwner is null ? "" : $"; {describeOwner()}";
			throw new IOException($"A UDP receive that was not canceled ended with OperationAborted at {DateTime.Now:HH:mm:ss.fff}: the socket was {socket}; the receive was pending for {Stopwatch.GetElapsedTime(started).TotalMilliseconds:F0} ms, started on thread {startingThread} ({(startedOnPool ? "thread pool" : "not thread pool")}) and failed on thread {Environment.CurrentManagedThreadId}{owner}.", exception);
		}
	}

	/// <summary>Receives the next datagram from <paramref name="from" />, logging and dropping those from elsewhere.</summary>
	/// <remarks>
	/// Port reuse can deliver datagrams from a previous test's peer.
	/// </remarks>
	public static async ValueTask<UdpReceiveResult> ReceiveFromAsync(UdpClient udp, IPEndPoint from, CancellationToken cancellationToken, Func<string>? describeOwner = null)
	{
		while (true)
		{
			UdpReceiveResult result = await ReceiveAsync(udp, cancellationToken, describeOwner);
			if (result.RemoteEndPoint.Equals(from))
			{
				return result;
			}

			TestContext.Current?.Output.WriteLine($"Dropped a datagram of {result.Buffer.Length} bytes from {result.RemoteEndPoint}, which is not {from}, at {DateTime.Now:HH:mm:ss.fff}: {Convert.ToHexString(result.Buffer, 0, Math.Min(result.Buffer.Length, 16))}");
		}
	}

	/// <summary>The next datagram from <paramref name="from" />, or null once <paramref name="wait" /> passed without one.</summary>
	public static async Task<byte[]?> TryReceiveFromAsync(UdpClient udp, IPEndPoint from, TimeSpan wait, CancellationToken cancellationToken)
	{
		using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
		timeout.CancelAfter(wait);
		try
		{
			return (await ReceiveFromAsync(udp, from, timeout.Token)).Buffer;
		}
		// A Windows socket can report the cancellation of a receive as OperationAborted.
		catch (Exception exception) when (exception is OperationCanceledException or SocketException { SocketErrorCode: SocketError.OperationAborted } && timeout.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
		{
			return null;
		}
	}
}

/// <summary>
/// A UdpClient that talks to one peer, whose datagrams alone it receives once the peer is known.
/// <paramref name="remote" /> is the peer; null takes the sender of the first datagram received for it.
/// </summary>
internal sealed class UdpDatagramTransport(UdpClient udp, IPEndPoint? remote = null) : IDatagramTransport
{
	private IPEndPoint? _remote = remote;

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		UdpReceiveResult result = _remote is { } peer ? await UdpReceiver.ReceiveFromAsync(udp, peer, cancellationToken) : await UdpReceiver.ReceiveAsync(udp, cancellationToken);
		_remote ??= result.RemoteEndPoint;
		result.Buffer.CopyTo(buffer);
		return result.Buffer.Length;
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		await udp.SendAsync(datagram, _remote, cancellationToken);
	}
}

/// <summary>Keeps a copy of each datagram sent, in order.</summary>
internal sealed class RecordingTransport(IDatagramTransport inner) : IDatagramTransport
{
	private readonly Lock _sync = new();
	private readonly List<byte[]> _sent = [];

	public byte[][] Sent
	{
		get
		{
			lock (_sync)
			{
				return [.. _sent];
			}
		}
	}

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	/// <summary>Runs as each datagram is sent, before the inner transport takes it.</summary>
	public Action? Sending { get; init; }

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		lock (_sync)
		{
			_sent.Add(datagram.ToArray());
		}

		Sending?.Invoke();
		return inner.SendAsync(datagram, cancellationToken);
	}
}

/// <summary>
/// A transport whose receives, the one under way included, return -1 once it is ended, as when the peer or socket goes away, losing any datagram taken; it also fails, hangs or drops sends on demand.
/// </summary>
internal sealed class EndableTransport(IDatagramTransport inner) : IDatagramTransport
{
	private readonly CancellationTokenSource _ended = new();
	private Exception? _failure;
	private volatile Exception? _sendFailure;
	private readonly TaskCompletionSource _sendsReleased = new(TaskCreationOptions.RunContinuationsAsynchronously);
	private volatile bool _sendsHang;
	private volatile bool _sendsDropped;
	private Func<CancellationToken, Exception>? _nextSendFailure;
	private SendHang? _nextSendHang;

	/// <summary>Ends the receives, the one under way included: they return -1, or throw <paramref name="failure" /> when given.</summary>
	public void End(Exception? failure = null)
	{
		_failure = failure;
		_ended.Cancel();
	}

	/// <summary>Drops the datagrams sent from now on while the sends succeed.</summary>
	public void DropSends()
	{
		_sendsDropped = true;
	}

	public void FailSends(Exception failure)
	{
		_sendFailure = failure;
	}

	/// <summary>Has the next send fail with what <paramref name="failure" /> makes of its token, with nothing sent.</summary>
	public void FailNextSend(Func<CancellationToken, Exception> failure)
	{
		Volatile.Write(ref _nextSendFailure, failure);
	}

	/// <summary>Holds the sends from now on until they are canceled or <see cref="ReleaseSends" /> lets them go, as those of a transport whose buffers are full.</summary>
	public void HangSends()
	{
		_sendsHang = true;
	}

	/// <summary>Lets the sends that <see cref="HangSends" /> holds go, and those after them.</summary>
	public void ReleaseSends()
	{
		_sendsHang = false;
		_sendsReleased.TrySetResult();
	}

	/// <summary>
	/// Has the next send wait until its token is canceled, run <paramref name="atCancellation" /> on the canceling thread, and then throw what <paramref name="failure" /> makes of the token, as a transport that reports cancellation with an exception of its own.
	/// </summary>
	public void HangNextSend(Action atCancellation, Func<CancellationToken, Exception> failure)
	{
		Volatile.Write(ref _nextSendHang, new SendHang(atCancellation, failure));
	}

	public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _ended.Token);
		int received;
		try
		{
			received = await inner.ReceiveAsync(buffer, linked.Token);
		}
		catch (OperationCanceledException) when (_ended.IsCancellationRequested)
		{
			return Ended();
		}

		// End may cancel between the inner receive's token check and its taking a datagram, which is then lost all the same.
		return _ended.IsCancellationRequested ? Ended() : received;
	}

	private int Ended()
	{
		return _failure is null ? -1 : throw _failure;
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return Interlocked.Exchange(ref _nextSendHang, null) is { } hang ? HangOnceAsync(hang, cancellationToken)
			: Interlocked.Exchange(ref _nextSendFailure, null) is { } next ? ValueTask.FromException(next(cancellationToken))
			: _sendsHang ? HangAsync(datagram, cancellationToken)
			: _sendFailure is { } failure ? ValueTask.FromException(failure)
			: _sendsDropped ? ValueTask.CompletedTask
			: inner.SendAsync(datagram, cancellationToken);
	}

	private async ValueTask HangAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
	{
		await _sendsReleased.Task.WaitAsync(cancellationToken);
		await inner.SendAsync(datagram, cancellationToken);
	}

	private static async ValueTask HangOnceAsync(SendHang hang, CancellationToken cancellationToken)
	{
		TaskCompletionSource canceled = new(TaskCreationOptions.RunContinuationsAsynchronously);
		using (cancellationToken.Register(() =>
		{
			hang.AtCancellation();
			canceled.TrySetResult();
		}))
		{
			await canceled.Task;
		}

		throw hang.Failure(cancellationToken);
	}

	private sealed record SendHang(Action AtCancellation, Func<CancellationToken, Exception> Failure);
}

/// <summary>
/// Holds every send from <see cref="HoldSends" /> on, or the next after <see cref="HoldNextSend" />, until canceled or <see cref="ReleaseSends" />, as a transport whose buffers stay full.
/// </summary>
internal sealed class HoldingSendTransport(IDatagramTransport inner) : IDatagramTransport
{
	private readonly TaskCompletionSource _held = new(TaskCreationOptions.RunContinuationsAsynchronously);
	private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);
	private volatile bool _holdAll;
	private volatile Func<ReadOnlyMemory<byte>, bool>? _holdMatching;
	private int _holdNext;
	private int _inProgress;
	private int _calls;
	private int _receives;

	public Task Held => _held.Task;

	/// <summary>The sends that started and have not returned, held or not.</summary>
	public int InProgress => Volatile.Read(ref _inProgress);

	/// <summary>The sends and receives that started.</summary>
	public int Calls => Volatile.Read(ref _calls);

	public int Receives => Volatile.Read(ref _receives);

	public void HoldSends()
	{
		_holdAll = true;
	}

	/// <summary>Holds the sends of the datagrams that <paramref name="matching" /> tells.</summary>
	public void HoldMatchingSends(Func<ReadOnlyMemory<byte>, bool> matching)
	{
		_holdMatching = matching;
	}

	public void HoldNextSend()
	{
		Volatile.Write(ref _holdNext, 1);
	}

	/// <summary>Lets the held sends and all later ones go.</summary>
	public void ReleaseSends()
	{
		_holdAll = false;
		_released.TrySetResult();
	}

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Interlocked.Increment(ref _calls);
		Interlocked.Increment(ref _receives);
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		Interlocked.Increment(ref _calls);
		Interlocked.Increment(ref _inProgress);
		try
		{
			if (_holdAll || Interlocked.Exchange(ref _holdNext, 0) is 1 || _holdMatching?.Invoke(datagram) is true)
			{
				_held.TrySetResult();
				await _released.Task.WaitAsync(cancellationToken);
			}

			await inner.SendAsync(datagram, cancellationToken);
		}
		finally
		{
			Interlocked.Decrement(ref _inProgress);
		}
	}
}

/// <summary>
/// Splits the first fragment of each ClientHello into two datagrams, the first of <paramref name="firstLength" /> body bytes, so that below 34 neither shows the whole random, as from a client that fragments at an odd size.
/// </summary>
internal sealed class ShortFirstFragmentTransport(IDatagramTransport inner, int firstLength = 16) : IDatagramTransport
{
	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		if (Split(datagram.Span) is not ({ } first, { } second))
		{
			await inner.SendAsync(datagram, cancellationToken);
			return;
		}

		await inner.SendAsync(first, cancellationToken);
		await inner.SendAsync(second, cancellationToken);
	}

	/// <summary>
	/// Splits a datagram whose first record holds a ClientHello fragment at offset 0 longer than the first part into a record of that part and a datagram of the rest; null for any other datagram.
	/// </summary>
	private (byte[] First, byte[] Second)? Split(ReadOnlySpan<byte> datagram)
	{
		if (!RecordFramer.TryRead(datagram, 0, out RawRecord record) || !record.IsPlaintextHandshake)
		{
			return null;
		}

		BufferReader reader = new(record.Payload);
		HandshakeFragmentHeader header = HandshakeMessage.ReadHeader(ref reader);
		if (header is not { Type: HandshakeType.ClientHello, FragmentOffset: 0 } || header.FragmentLength <= firstLength || reader.Remaining < header.FragmentLength)
		{
			return null;
		}

		ReadOnlySpan<byte> body = reader.ReadBytes(header.FragmentLength);
		byte[] first = Fragment(record, header, body.Slice(0, firstLength), 0);
		byte[] rest = Fragment(record, header, body.Slice(firstLength), firstLength);
		return (first, [.. rest, .. datagram.Slice(record.Length)]);
	}

	private static byte[] Fragment(RawRecord record, HandshakeFragmentHeader header, ReadOnlySpan<byte> part, int offset)
	{
		byte[] fragment = new byte[RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize + part.Length];
		RecordProtection.WriteDtls12Header(fragment, ContentType.Handshake, record.Version, record.Sequence, HandshakeMessage.HeaderSize + part.Length);
		HandshakeMessage.WriteHeader(fragment.AsSpan(RecordProtection.Dtls12HeaderSize), HandshakeType.ClientHello, header.Length, header.Sequence, header.FragmentOffset + offset, part.Length);
		part.CopyTo(fragment.AsSpan(RecordProtection.Dtls12HeaderSize + HandshakeMessage.HeaderSize));
		return fragment;
	}
}

/// <summary>Drops every datagram sent while muted, as a peer that lost its state says nothing more.</summary>
internal sealed class MutableTransport(IDatagramTransport inner) : IDatagramTransport
{
	public bool Muted { get; set; }

	public ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReceiveAsync(buffer, cancellationToken);
	}

	public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
	{
		return Muted ? ValueTask.CompletedTask : inner.SendAsync(datagram, cancellationToken);
	}
}

internal sealed class RecordingStream(Stream inner) : Stream
{
	private readonly Lock _sync = new();
	private readonly List<byte[]> _written = [];
	private int _disposals;

	public byte[][] Written
	{
		get
		{
			lock (_sync)
			{
				return [.. _written];
			}
		}
	}

	/// <summary>Runs as each write, once recorded, passes its bytes on.</summary>
	public Action? Writing { get; set; }

	/// <summary>How many times the stream was disposed; each disposes the inner stream.</summary>
	public int Disposals => Volatile.Read(ref _disposals);

	public override bool CanRead => inner.CanRead;

	public override bool CanSeek => false;

	public override bool CanWrite => inner.CanWrite;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override void Flush()
	{
		inner.Flush();
	}

	public override Task FlushAsync(CancellationToken cancellationToken)
	{
		return inner.FlushAsync(cancellationToken);
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		return inner.Read(buffer, offset, count);
	}

	public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		return inner.ReadAsync(buffer, cancellationToken);
	}

	public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return inner.ReadAsync(buffer, offset, count, cancellationToken);
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		Record(buffer.AsSpan(offset, count));
		inner.Write(buffer, offset, count);
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Record(buffer.Span);
		return inner.WriteAsync(buffer, cancellationToken);
	}

	public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
	{
		return WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		if (disposing)
		{
			Interlocked.Increment(ref _disposals);
			inner.Dispose();
		}

		base.Dispose(disposing);
	}

	private void Record(ReadOnlySpan<byte> bytes)
	{
		lock (_sync)
		{
			_written.Add(bytes.ToArray());
		}

		Writing?.Invoke();
	}
}

/// <summary>Connected pairs of loopback TCP streams, for tests of <see cref="TlsStream" />.</summary>
internal static class TcpStreams
{
	/// <remarks>The returned streams own their sockets, and a failed connect or accept also disposes the socket that the other made.</remarks>
	public static async Task<(NetworkStream Client, NetworkStream Server)> ConnectAsync(CancellationToken cancellationToken)
	{
		using TcpListener listener = new(IPAddress.Loopback, 0);
		listener.Start();
		Task<TcpClient> accepted = listener.AcceptTcpClientAsync(cancellationToken).AsTask();
		TcpClient client = new();
		try
		{
			await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, cancellationToken);
		}
		catch
		{
			client.Dispose();
			// The accept ends with the listener; a connection it took must still be closed.
			listener.Stop();
			if (await ProtocolTransports.CaptureAsync(accepted) is null)
			{
				(await accepted).Dispose();
			}

			throw;
		}

		TcpClient server;
		try
		{
			server = await accepted;
		}
		catch
		{
			client.Dispose();
			throw;
		}

		return (client.GetStream(), server.GetStream());
	}
}
