using System.Threading.RateLimiting;

namespace Tls;

/// <summary>The settings of a <see cref="DtlsListener" />.</summary>
/// <remarks>
/// <see cref="DtlsListener.Listen" /> copies them, <see cref="EngineOptions" /> included, so changing them afterwards changes no listener started before, nor its connections.
/// </remarks>
public sealed class DtlsListenerOptions
{
	/// <summary>Options for accepted connections; the listener gives each one its own connection ID.</summary>
	public DtlsEngineOptions EngineOptions { get; set; } = new();

	/// <summary>Length of the connection IDs handed out, up to 16 bytes; 0 demultiplexes by address only.</summary>
	/// <remarks>Clients that do not support connection IDs keep working by address.</remarks>
	public int ConnectionIdLength { get; set; } = 8;

	/// <summary>
	/// Fills each connection ID that the listener hands out, the one of the handshake and the spares of DTLS 1.3 (RFC 9147, Section 9), with <see cref="ConnectionIdLength" /> bytes, so that the application can put in them what a router in front of its servers routes records by, such as the number of the server; null fills them at random.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The listener keeps its connection IDs apart: it asks again for one that another of its connections holds, 16 times at most.
	/// When the generator returns false, the connection goes without a connection ID, served by address, or its engine hands out fewer spares (Section 9).
	/// When it throws, or gives 16 taken ones in a row, the listener logs an error and drops the handshake, or hands out fewer spares, rather than fill in a connection ID that the router would not take.
	/// </para>
	/// <para>
	/// It runs on the loop that receives the datagrams of every connection, and under the lock of a transport for spares, so it must return at once and may be called from several threads.
	/// Keep most of each connection ID random: records that carry a predictable one reach the connection from any address, so an off-path attacker could aim records at it; and what it carries in the clear shows to observers and links the paths of the connection, which a new connection ID on a new path is meant to prevent (RFC 9147, Section 11; RFC 9146, Section 8).
	/// </para>
	/// <para>The listener routes datagrams only to its own connections.</para>
	/// </remarks>
	//= 9147-9-11
	public DtlsConnectionIdGenerator? ConnectionIdGenerator { get; set; }

	/// <summary>Handshakes in progress at most; further ClientHello messages are dropped.</summary>
	/// <remarks>
	/// <para>
	/// A handshake counts from the ClientHello whose cookie starts it until its connection has a place in the backlog of AcceptAsync, which it may wait for, or until it failed: a failed handshake keeps no place, whether or not anybody accepts.
	/// </para>
	/// <para>
	/// It also bounds the failed connections that answer their client with their alert.
	/// Once a connection whose session failed with an alert ends, by its handshake failing or the application disposing it, the listener answers the client's repeated records with that alert for three retransmission timeouts and at most a minute (RFC 9147, Section 5.10).
	/// It releases the transport at once and keeps only the alert, the connection's addresses and connection IDs, and a timer.
	/// One that fails beyond this many is released without answering again, as its alert went out once already.
	/// </para>
	/// </remarks>
	public int MaxPendingHandshakes { get; set; } = 1024;

	/// <summary>
	/// Completed handshakes waiting for AcceptAsync, at most; a handshake that completes beyond them waits for room as a handshake in progress (<see cref="MaxPendingHandshakes" />).
	/// </summary>
	/// <remarks>A handshake that fails takes no room: it is logged instead (see <see cref="DtlsListener.AcceptAsync" />).</remarks>
	public int AcceptBacklog { get; set; } = 128;

	/// <summary>Received datagrams buffered per connection before later ones are dropped.</summary>
	public int ReceiveQueueCapacity { get; set; } = 256;

	/// <summary>How a client that appears at a new address, as after a NAT rebinding, is checked before the connection follows it there.</summary>
	public DtlsPeerAddressValidation PeerAddressValidation { get; set; }

	/// <summary>
	/// Limits how often the listener decrypts the Encrypted Client Hello (RFC 9849) of a ClientHello whose address no cookie has proven yet; null, the default, limits nothing.
	/// </summary>
	/// <remarks>
	/// <para>
	/// A ClientHello whose encrypted_client_hello names the config_id and cipher suite of one of the configuration's EncryptedClientHelloKeys costs a key agreement of the key's KEM and an AEAD decryption for each such key before the listener can answer it with a HelloRetryRequest, several times more with P-384 or P-521 than with X25519.
	/// A spoofed source address is enough to cause it: the stateless cookie exchange of DTLS comes after the decryption, unlike over TCP, where RFC 9849, Section 10.10.3 bounds such work by the connections an attacker can open.
	/// </para>
	/// <para>
	/// The listener takes one permit with AttemptAcquire before it decrypts such a ClientHello, and disposes the lease once the decryption and its answer ended, however they end.
	/// Without a permit, it drops the ClientHello unanswered and logs it at Debug; the client sends it again when its retransmission timer fires.
	/// What the limiter or its lease throws, an ObjectDisposedException included, drops the ClientHello too, logged as a datagram that the listener could not route: at Warning the first time for the limiter, and at Debug after it.
	/// </para>
	/// <para>
	/// A TokenBucketRateLimiter bounds the decryptions in a period; a ConcurrencyLimiter bounds how many run at once, over the listeners that share it.
	/// ClientHellos with a valid cookie, which the engine decrypts once the address is proven, and those that the listener does not decrypt, without encrypted_client_hello or naming no key, as GREASE ECH mostly does, take no permit.
	/// The limiter is shared by every address, so a flood that exhausts it delays legitimate ECH clients too, without making the server do more: give it more permits than they need, as a TokenBucketRateLimiter with a burst does.
	/// The listener neither disposes it nor waits for permits.
	/// </para>
	/// </remarks>
	public RateLimiter? EncryptedClientHelloDecryptionLimiter { get; set; }

	/// <summary>A copy that changes to this object and to its <see cref="EngineOptions" /> do not reach, taken before the options are checked.</summary>
	/// <exception cref="ArgumentNullException"><see cref="EngineOptions" /> is null.</exception>
	internal DtlsListenerOptions Snapshot()
	{
		DtlsListenerOptions copy = (DtlsListenerOptions)MemberwiseClone();
		copy.EngineOptions = EngineOptions?.Snapshot() ?? throw new ArgumentNullException(nameof(EngineOptions));
		return copy;
	}
}
