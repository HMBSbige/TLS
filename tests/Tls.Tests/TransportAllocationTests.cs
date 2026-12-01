using System.Buffers;
using System.Net;

namespace Tls.Tests;

/// <summary>Measures steady-state DTLS message allocation and retention of caller state.</summary>
public class TransportAllocationTests : DtlsTestBase
{
	/// <summary>The round trips measured, each a message each way, over which an object of the smallest size, 24 bytes, per message would come to more than 230 KiB.</summary>
	private const int RoundTrips = 5000;

	/// <summary>
	/// The most a measure may allocate: what the pool threads running the continuations allocate of their own, as a thread the pool adds, and the ends of their allocation contexts that a collection during the run counts.
	/// </summary>
	private const long Bound = 64 * 1024;

	/// <summary>
	/// The most times the round trips are measured, each once the process is quiet (<see cref="AllocationMeasurement.QuietAsync" />), as the count of allocated bytes is the process's and takes in whatever else allocates meanwhile.
	/// The least measure is the transports' own, as a transport that allocates for each message passes the bound in every one.
	/// </summary>
	private const int Measures = 10;

	[Test]
	[NotInParallel]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task MessagesOfAWarmConnection_AllocateNothing(DtlsProtocols protocol, bool cancellable, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(MemoryDatagramEnd clientEnd, MemoryDatagramEnd serverEnd) = MemoryDatagramEnd.CreatePair();
		// Private pools keep other tests from consuming arrays reserved during warm-up.
		await using DtlsTransport client = new(clientEnd, clientContext) { PlaintextPool = ArrayPool<byte>.Create() };
		await using DtlsTransport server = new(serverEnd, serverContext) { PlaintextPool = ArrayPool<byte>.Create() };
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		using CancellationTokenSource caller = new();
		long allocated = await LeastAllocatedAsync(client, server, cancellable ? caller.Token : default, cancellationToken);

		// Unless pooled or reused, each message would allocate the state machines of the path's receives and sends, the parked call of each send and waiting receive, and with a caller's token, its registration for each such call.
		await Assert.That(allocated).IsLessThan(Bound).Because(await AllocationMeasurement.IdleNoteAsync(allocated, Bound, cancellationToken));
	}

	[Test]
	[NotInParallel]
	[Arguments(DtlsProtocols.Dtls12, false)]
	[Arguments(DtlsProtocols.Dtls12, true)]
	[Arguments(DtlsProtocols.Dtls13, false)]
	[Arguments(DtlsProtocols.Dtls13, true)]
	public async Task MessagesOfAWarmConnectionOfAListener_AllocateNothing(DtlsProtocols protocol, bool cancellable, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		await using DtlsListener listener = DtlsListener.Listen(new IPEndPoint(IPAddress.Loopback, 0), serverContext);
		await using DtlsTransport client = await DtlsTransport.ConnectAsync(listener.LocalEndPoint, clientContext, cancellationToken: cancellationToken);
		await using DtlsTransport server = await listener.AcceptAsync(cancellationToken);
		using CancellationTokenSource caller = new();
		long allocated = await LeastAllocatedAsync(client, server, cancellable ? caller.Token : default, cancellationToken);

		await Assert.That(allocated).IsLessThan(Bound).Because(await AllocationMeasurement.IdleNoteAsync(allocated, Bound, cancellationToken));
	}

	[Test]
	[Arguments(DtlsProtocols.Dtls12)]
	[Arguments(DtlsProtocols.Dtls13)]
	public async Task ReceiveThatItsCallerCanceled_LeavesNothingOfTheCallerWithTheConnection(DtlsProtocols protocol, CancellationToken cancellationToken)
	{
		using DtlsConfiguration clientContext = ClientContext(protocol);
		using DtlsConfiguration serverContext = ServerContext();
		(MemoryDatagramEnd clientEnd, MemoryDatagramEnd serverEnd) = MemoryDatagramEnd.CreatePair();
		await using DtlsTransport client = new(clientEnd, clientContext);
		await using DtlsTransport server = new(serverEnd, serverContext);
		await Task.WhenAll(client.HandshakeAsync(cancellationToken).AsTask(), server.HandshakeAsync(cancellationToken).AsTask());
		WeakReference<byte[]> held = await CancelAReceiveAsync(server);
		bool kept = await OutlivesCollectionsAsync(held, cancellationToken);
		await client.SendAsync("ping"u8.ToArray(), cancellationToken);
		int received = await server.ReceiveAsync(new byte[16], cancellationToken);

		// The call the receive parked stays with the connection for the next receive that waits, which may come much later, so the receive's end lets go of the caller's token and registration, through which the linked application source's registrations and what they refer to would stay reachable.
		await Assert.That(kept).IsFalse();
		await Assert.That(received).IsEqualTo(4);
	}

	/// <summary>
	/// Whether what <paramref name="held" /> refers to outlives five seconds of collections, as the continuations of the receive that let go of it may run on for a moment on the thread that completed it, whose frames refer to it until they return.
	/// </summary>
	private static async Task<bool> OutlivesCollectionsAsync(WeakReference<byte[]> held, CancellationToken cancellationToken)
	{
		for (int attempt = 0; attempt < 50; attempt++)
		{
			GC.Collect();
			GC.WaitForPendingFinalizers();
			GC.Collect();
			if (!held.TryGetTarget(out _))
			{
				return false;
			}

			await Task.Delay(TimeSpan.FromMilliseconds(100), cancellationToken);
		}

		return true;
	}

	/// <summary>
	/// Cancels a pending receive whose linked token reaches a megabyte through the application's cancellation registration, and lets go of both sources, as the application does once the receive threw.
	/// </summary>
	/// <remarks>A separate method releases stack references to the application's state before collection.</remarks>
	private static async Task<WeakReference<byte[]>> CancelAReceiveAsync(DtlsTransport transport)
	{
		byte[] state = new byte[1024 * 1024];
		using CancellationTokenSource application = new();
		_ = application.Token.UnsafeRegister(static held => GC.KeepAlive(held), state);
		using CancellationTokenSource caller = CancellationTokenSource.CreateLinkedTokenSource(application.Token);
		ValueTask<int> receive = transport.ReceiveAsync(new byte[16], caller.Token);
		await caller.CancelAsync();
		try
		{
			_ = await receive;
		}
		catch (OperationCanceledException)
		{
			// As the caller's cancellation ends it.
		}

		return new WeakReference<byte[]>(state);
	}

	/// <summary>
	/// Returns the lowest allocation across up to <see cref="Measures" /> samples after a full <see cref="RoundTrips" /> warm-up.
	/// <paramref name="token" /> is the token that the sends and the receives take, as the application's.
	/// </summary>
	private static async Task<long> LeastAllocatedAsync(DtlsTransport client, DtlsTransport server, CancellationToken token, CancellationToken cancellationToken)
	{
		byte[] message = new byte[64];
		byte[] buffer = new byte[2048];
		// Warm-up drains post-handshake traffic and primes state machines, operation slots, plaintext buffers and cancellation registrations.
		await ExchangeAsync(client, server, message, buffer, RoundTrips, token);
		long allocated = long.MaxValue;
		for (int measure = 0; measure < Measures && allocated >= Bound; measure++)
		{
			await AllocationMeasurement.QuietAsync(cancellationToken);
			long before = GC.GetTotalAllocatedBytes(precise: true);
			await ExchangeAsync(client, server, message, buffer, RoundTrips, token);
			allocated = Math.Min(allocated, GC.GetTotalAllocatedBytes(precise: true) - before);
		}

		return allocated;
	}

	private static async Task ExchangeAsync(DtlsTransport client, DtlsTransport server, byte[] message, byte[] buffer, int roundTrips, CancellationToken cancellationToken)
	{
		for (int i = 0; i < roundTrips; i++)
		{
			await client.SendAsync(message, cancellationToken);
			_ = await server.ReceiveAsync(buffer, cancellationToken);
			await server.SendAsync(message, cancellationToken);
			_ = await client.ReceiveAsync(buffer, cancellationToken);
		}
	}
}
