using System.Buffers;
using System.Buffers.Binary;
using System.Reflection;
using Tls.Engine;
using Tls.Protocol;

namespace Tls.Tests.Conformance;

/// <summary>
/// Rotating the ECH keys of a running server with <see cref="TlsEncryptedClientHelloKeyRing" />: an update reaches new handshakes within a cookie period, a key that it leaves out still opens the second ClientHellos of handshakes that began with it, and a stateless HelloRetryRequest repeats unchanged within the period (RFC 9849, Sections 4.1, 7.1.1 and 8.1; RFC 9147, Section 5.5).
/// </summary>
public class Rfc9849EchKeyRingTests : EncryptedClientHelloTestBase
{
	private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

	private TlsEncryptedClientHelloKey NextKey { get; } = TlsEncryptedClientHelloKey.Generate(PublicName, 8, maximumNameLength: 32);

	[Test]
	[Covers("9849-4.1-1")]
	[Covers("9849-8.1-2")]
	public async Task KeyThatAnUpdateAdds_DecryptsFromTheNextCookiePeriod_AndTheOldOneStillDoes()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration current = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration next = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([NextKey])));
		bool first = Accepts(current, serverContext);

		// Rotation: the next key is published and becomes the retry config, the current one stays for the clients that cached it.
		ring.Update([NextKey, new TlsEncryptedClientHelloKey(Key.Config, Key.PrivateKey, isRetryConfig: false)]);
		bool nextInThePeriod = Accepts(next, serverContext);
		cookieTime.Advance(TimeSpan.FromSeconds(30));
		bool nextAfterThePeriod = Accepts(next, serverContext);
		bool currentAfterThePeriod = Accepts(current, serverContext);

		// The update reaches first ClientHellos once the cookie period that took the earlier set has passed.
		await Assert.That(first).IsTrue();
		await Assert.That(nextInThePeriod).IsFalse();
		await Assert.That(nextAfterThePeriod).IsTrue();
		await Assert.That(currentAfterThePeriod).IsTrue();
	}

	[Test]
	[Covers("9849-7.1-8")]
	public async Task RejectedEch_GetsTheRetryConfigsOfTheSetInForce()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration stale = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 9)])));
		ring.Update([NextKey, new TlsEncryptedClientHelloKey(Key.Config, Key.PrivateKey, isRetryConfig: false)]);
		cookieTime.Advance(TimeSpan.FromSeconds(30));
		using DtlsEngine client = new(stale);
		using DtlsEngine server = new(serverContext);
		(Exception? failure, _) = RunToFailure(client, server);

		// The retired key still decrypts, but the retry configs advertise only its successor.
		await Assert.That(AsDtlsException(failure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(Convert.ToHexString(AsDtlsException(failure)?.EncryptedClientHelloRetryConfigList.ToArray() ?? [])).IsEqualTo(Convert.ToHexString(TlsEncryptedClientHelloKey.CreateConfigList([NextKey])));
	}

	[Test]
	[Covers("9849-7.1-8")]
	public async Task KeyThatAnUpdateMakesARetryConfigAtOnce_IsSentFromTheNextCookiePeriod_AndAClientRejectedMeanwhileConnectsAgainWithTheOldOne()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration current = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration stale = DtlsConfiguration.CreateClient(ClientOptions(StaleConfigList));
		// The first ClientHello of the period takes the set that the period decrypts with.
		bool first = Accepts(current, serverContext);

		// An update that makes the new key the first retry config at once, rather than serve with it for a period first, as the rotation would have it.
		// First ClientHellos of the period still decrypt with the set of its start, which lacks the new key.
		ring.Update([NextKey, Key]);
		byte[] inThePeriod = RetryConfigsFor(stale, serverContext);
		using DtlsConfiguration retrying = DtlsConfiguration.CreateClient(ClientOptions(inThePeriod));
		bool retryInThePeriod = Accepts(retrying, serverContext);
		cookieTime.Advance(TimeSpan.FromSeconds(30));
		byte[] afterThePeriod = RetryConfigsFor(stale, serverContext);

		// Within the period the client gets the retry configs that new handshakes decrypt, the old key alone, and connects again with it; from the next period on, the set as the update ordered it.
		await Assert.That(first).IsTrue();
		await Assert.That(Convert.ToHexString(inThePeriod)).IsEqualTo(Convert.ToHexString(TlsEncryptedClientHelloKey.CreateConfigList([Key])));
		await Assert.That(retryInThePeriod).IsTrue();
		await Assert.That(Convert.ToHexString(afterThePeriod)).IsEqualTo(Convert.ToHexString(TlsEncryptedClientHelloKey.CreateConfigList([NextKey, Key])));
	}

	[Test]
	[Covers("9849-7.1-8")]
	public async Task UpdateThatReplacesEveryKey_SendsTheRetryConfigsOfTheNewSetAtOnce_AsNoneOfThePeriodIsLeft()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration current = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsConfiguration stale = DtlsConfiguration.CreateClient(ClientOptions(StaleConfigList));
		bool first = Accepts(current, serverContext);

		// The keys that first ClientHellos decrypt with in the period are all gone from the set, which may be an incident: the server sends none of them, and the retry configs of the new set, which the client's next handshake decrypts with from the next period on.
		ring.Update([NextKey]);
		byte[] inThePeriod = RetryConfigsFor(stale, serverContext);

		await Assert.That(first).IsTrue();
		await Assert.That(Convert.ToHexString(inThePeriod)).IsEqualTo(Convert.ToHexString(TlsEncryptedClientHelloKey.CreateConfigList([NextKey])));
	}

	[Test]
	[Covers("9849-7.1.1-3")]
	[Arguments("removed")]
	[Arguments("reordered")]
	public async Task KeyOfAStatelessHelloRetryRequest_StillOpensTheSecondClientHelloAfterAnUpdate(string update)
	{
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = StatelessRetry(clientContext, serverContext, out byte[] helloRetryRequest);

		// Between the HelloRetryRequest and the second ClientHello, an update leaves the key out, or puts another ahead of it, which would have moved it had the cookie named it by its place in the set.
		// The cookie names it by its ID, and the ring still holds it.
		ring.Update(update is "removed" ? [NextKey] : [NextKey, Key]);
		HandshakeEdits.Receive(client, [helloRetryRequest]);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });
		Drive(Pump(client, server), client, server, SessionPump.Drain(client));

		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[Covers("9147-5.5-5")]
	public async Task RetransmittedClientHello_GetsTheSameStatelessHelloRetryRequest_AcrossAnUpdateWithinThePeriod()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		byte[] clientHello = FirstHello(clientContext);
		byte[] first = Answer(serverContext, clientHello);

		// RFC 9147, Section 5.5: "Senders MUST NOT change handshake message bytes upon retransmission".
		// The update leaves the key out, which would turn the accepted ECH into a rejected one, but the period keeps the set it took; the next period answers with the new set.
		ring.Update([NextKey]);
		byte[] again = Answer(serverContext, clientHello);
		cookieTime.Advance(TimeSpan.FromSeconds(30));
		byte[] later = Answer(serverContext, clientHello);

		await Assert.That(Convert.ToHexString(again)).IsEqualTo(Convert.ToHexString(first));
		await Assert.That(Convert.ToHexString(later)).IsNotEqualTo(Convert.ToHexString(first));
	}

	[Test]
	[Covers("9147-5.5-5")]
	public async Task RetransmittedClientHello_GetsTheSameStatelessHelloRetryRequest_WhenACallOfThePeriodBeforeTakesTheLockAfterTheNextPeriodTookItsSet()
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		byte[] clientHello = FirstHello(clientContext);
		_ = Answer(serverContext, clientHello);
		Lock sync = EchPeriodLock(serverContext);
		byte[] inTheNextPeriod;
		Task<byte[]> retransmission;
		sync.Enter();
		try
		{
			// A retransmission of the ClientHello comes as the period ends, and waits for the lock of the period's set, which another call holds.
			// Meanwhile the next period begins, its first call takes the set, which accepts the ECH, and an update leaves the key out.
			retransmission = RunUntilItWaits(() => Answer(serverContext, clientHello));
			cookieTime.Advance(TimeSpan.FromSeconds(30));
			inTheNextPeriod = Answer(serverContext, clientHello);
			ring.Update([NextKey]);
		}
		finally
		{
			sync.Exit();
		}

		byte[] waited = await retransmission.WaitAsync(Patience);
		byte[] again = Answer(serverContext, clientHello);

		// RFC 9147, Section 5.5: the call that waited takes the set of the period in which it takes the lock, and leaves the next period the set that its first call took, so that the HelloRetryRequest of the ClientHello stays the same within it.
		// Had the call put back the set of the period before, the next call would have taken the update, which rejects the ECH.
		await Assert.That(Convert.ToHexString(waited)).IsEqualTo(Convert.ToHexString(inTheNextPeriod));
		await Assert.That(Convert.ToHexString(again)).IsEqualTo(Convert.ToHexString(inTheNextPeriod));
	}

	[Test]
	[Covers("9147-5.5-5")]
	[Covers("9849-7.1-7")]
	[Arguments(true)]
	[Arguments(false)]
	public async Task StatelessHelloRetryRequest_ThatThePeriodEndsDuring_TakesItsCookieInThePeriodOfItsKeys(bool accepted)
	{
		ManualTimeProvider cookieTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring), cookieTime);
		// A config of another key under the same config_id, which the server tries and fails to decrypt with, as one from before a rotation of the key.
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(accepted ? ConfigList : TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 7, maximumNameLength: 32)])));
		byte[] clientHello = FirstHello(clientContext);
		ContextSettings settings = serverContext.AcquireSettings();
		CookieProtector cookies = settings.Cookies ?? throw new InvalidOperationException("A server configuration issues cookies.");
		uint period = cookies.CurrentPeriod;
		ManualRateLimiter limiter = new() { Permits = 1 };
		byte[] first;
		try
		{
			// The period ends once the answer took the set of its period: as the decryption takes its permit, when an update leaves the key out too, or once a rejection derived its bytes, before the cookie.
			if (accepted)
			{
				limiter.Acquiring = () =>
				{
					cookieTime.Advance(TimeSpan.FromSeconds(30));
					ring.Update([NextKey]);
				};
			}
			else
			{
				cookies.KeysTaken = () =>
				{
					cookies.KeysTaken = null;
					cookieTime.Advance(TimeSpan.FromSeconds(30));
				};
			}

			first = Answer(serverContext, clientHello, limiter);
		}
		finally
		{
			cookies.KeysTaken = null;
			settings.Release();
		}

		byte[] again = Answer(serverContext, clientHello);

		// RFC 9147, Section 5.5: within a cookie period, a retransmitted ClientHello gets the same HelloRetryRequest, so an answer makes its cookie, and derives the bytes of a rejection (RFC 9849, Section 7.1), in the period of the set it decrypted with.
		await Assert.That(CookiePeriodOf(first)).IsEqualTo(period);
		await Assert.That(CookiePeriodOf(again)).IsEqualTo(period + 1);
		await Assert.That(CookiePeriodOf(first) != CookiePeriodOf(again) || first.AsSpan().SequenceEqual(again)).IsTrue();
	}

	[Test]
	public async Task KeyThatAnUpdateLeavesOut_IsDestroyedTwoMinutesLater()
	{
		ManualTimeProvider time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		ring.Update([NextKey]);
		int held = ring.HeldCount;
		time.Advance(TlsEncryptedClientHelloKeyRing.RetiredKeyLifetime - TimeSpan.FromSeconds(1));
		int before = ring.HeldCount;
		time.Advance(TimeSpan.FromSeconds(1));

		// The ring's timer destroys it, with no handshake to look for it.
		await Assert.That(held).IsEqualTo(2);
		await Assert.That(before).IsEqualTo(2);
		await Assert.That(ring.HeldCount).IsEqualTo(1);
		await Assert.That(ring.Count).IsEqualTo(1);
	}

	[Test]
	public async Task UnchangedUpdates_KeepTheLoadedKey_AndRetireNothing()
	{
		// An application that applies its set again and again, as from a periodic refresh of its configuration store, with fresh copies of the same bytes.
		ManualTimeProvider time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		EchServerKey loaded = ring.Snapshot.Keys.Single();
		for (int i = 0; i < 3; ++i)
		{
			ring.Update([new TlsEncryptedClientHelloKey(Key.Config.ToArray(), Key.PrivateKey.ToArray())]);
		}

		await Assert.That(ring.Count).IsEqualTo(1);
		await Assert.That(ring.HeldCount).IsEqualTo(1);
		await Assert.That(ring.Snapshot.Keys.Single()).IsSameReferenceAs(loaded);
	}

	[Test]
	public async Task UpdateThatOnlyStopsSendingAKey_KeepsTheLoadedKey()
	{
		// Whether a key is a retry config, and where it goes, belong to the set: the key stays the one loaded, and the retry configs follow the set.
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		EchServerKey loaded = ring.Snapshot.Keys.Single();
		ring.Update([NextKey, new TlsEncryptedClientHelloKey(Key.Config, Key.PrivateKey, isRetryConfig: false)]);
		EchKeySnapshot rotated = ring.Snapshot;

		await Assert.That(ring.HeldCount).IsEqualTo(2);
		await Assert.That(rotated.Keys[1]).IsSameReferenceAs(loaded);
		await Assert.That(Convert.ToHexString(rotated.RetryConfigsWithin(ushort.MaxValue, rotated) ?? [])).IsEqualTo(Convert.ToHexString(TlsEncryptedClientHelloKey.CreateConfigList([NextKey])));
	}

	[Test]
	public async Task KeyThatComesBack_IsTakenBack_AndOutlivesItsRetirement()
	{
		ManualTimeProvider time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		EchServerKey loaded = ring.Snapshot.Keys.Single();
		ring.Update([NextKey]);
		time.Advance(TimeSpan.FromMinutes(1));
		ring.Update([Key]);
		int held = ring.HeldCount;
		// Two minutes after the update that left it out, which would have destroyed it.
		time.Advance(TimeSpan.FromMinutes(1));
		int heldThen = ring.HeldCount;
		bool usable = loaded.TryCopyPrivateKey(new byte[loaded.Kem.PrivateKeyLength]);
		time.Advance(TimeSpan.FromMinutes(1));

		// The key is the one loaded first, back in the set rather than beside a copy of itself; the next key, left out a minute after the key came back, goes two minutes after that.
		await Assert.That(ring.Snapshot.Keys.Single()).IsSameReferenceAs(loaded);
		await Assert.That(held).IsEqualTo(2);
		await Assert.That(heldThen).IsEqualTo(2);
		await Assert.That(usable).IsTrue();
		await Assert.That(ring.HeldCount).IsEqualTo(1);
	}

	[Test]
	public async Task KeyThatComesBack_AfterItsDestructionDuringTheUpdate_IsLoadedAgain()
	{
		// The update loads the new key outside the ring's lock, and the key that it takes back meets its time meanwhile: the ring takes back no key that it destroyed, and loads the key anew.
		ManualTimeProvider time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		EchServerKey first = ring.Snapshot.Keys.Single();
		ring.Update([NextKey]);
		time.Advance(TlsEncryptedClientHelloKeyRing.RetiredKeyLifetime - TimeSpan.FromSeconds(1));
		TlsEncryptedClientHelloKey third = TlsEncryptedClientHelloKey.Generate(PublicName, 9);
		CallbackMemory privateKey = new(third.PrivateKey.ToArray(), () => time.Advance(TimeSpan.FromSeconds(1)));
		ring.Update([Key, new TlsEncryptedClientHelloKey(third.Config, privateKey.Memory)]);
		EchServerKey taken = ring.Snapshot.Keys[0];

		await Assert.That(privateKey.Called).IsTrue();
		await Assert.That(first.TryCopyPrivateKey(new byte[first.Kem.PrivateKeyLength])).IsFalse();
		await Assert.That(taken).IsNotSameReferenceAs(first);
		await Assert.That(taken.TryCopyPrivateKey(new byte[taken.Kem.PrivateKeyLength])).IsTrue();
		await Assert.That(ring.Count).IsEqualTo(2);
		await Assert.That(ring.HeldCount).IsEqualTo(3);
	}

	[Test]
	public async Task UpdateThatFails_LeavesTheRingAsItWas()
	{
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		TlsEncryptedClientHelloKey noRetryConfig = new(NextKey.Config, NextKey.PrivateKey, isRetryConfig: false);

		await Assert.That(() => ring.Update([noRetryConfig])).Throws<ArgumentException>();
		await Assert.That(() => ring.Update([NextKey, NextKey])).Throws<ArgumentException>();
		await Assert.That(ring.Count).IsEqualTo(1);
		await Assert.That(Accepts(clientContext, serverContext)).IsTrue();
	}

	[Test]
	[Covers("9849-4.1-1")]
	[Arguments("as it is read")]
	[Arguments("as it creates the timer")]
	[Arguments("as it sets the timer")]
	public async Task UpdateThatTheClockFails_LeavesTheRingAsItWas_AndTakesEffectOnceTheClockWorks(string failure)
	{
		// The ring creates its timer for the first key that an update leaves out, and sets it for the next.
		// The update that fails takes back the key that the one before left out, where the clock fails as it is read, and otherwise leaves out the current key.
		FailingClock time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		if (failure is not "as it creates the timer")
		{
			ring.Update([NextKey]);
		}

		TlsEncryptedClientHelloKey current = failure is "as it creates the timer" ? Key : NextKey;
		TlsEncryptedClientHelloKey[] update = failure switch
		{
			"as it is read" => [Key],
			"as it creates the timer" => [NextKey],
			_ => [TlsEncryptedClientHelloKey.Generate(PublicName, 9, maximumNameLength: 32)]
		};
		EchKeySnapshot before = ring.Snapshot;
		int heldBefore = ring.HeldCount;
		Fail(true);
		await Assert.That(() => ring.Update(update)).ThrowsExactly<ClockFailure>();
		Fail(false);
		EchKeySnapshot after = ring.Snapshot;
		int heldAfter = ring.HeldCount;
		bool usableAfter = after.Keys.All(IsUsable);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(TlsEncryptedClientHelloKey.CreateConfigList([current])));
		bool accepted = Accepts(clientContext, serverContext);
		ring.Update(update);
		string updated = string.Join(",", ring.Snapshot.Keys.Select(static key => Convert.ToHexString(key.Config.Raw)));
		bool usableUpdated = ring.Snapshot.Keys.All(IsUsable);
		time.Advance(TlsEncryptedClientHelloKeyRing.RetiredKeyLifetime);

		// What the application's clock throws as the update reads it, or creates or sets the timer that destroys the keys that the update leaves out, comes before anything changes: the ring keeps its set, whose keys still decrypt, and the keys that updates left out, and the update takes effect once the clock works, after which the keys that the updates left out go on time.
		await Assert.That(after).IsSameReferenceAs(before);
		await Assert.That(heldAfter).IsEqualTo(heldBefore);
		await Assert.That(usableAfter).IsTrue();
		await Assert.That(accepted).IsTrue();
		await Assert.That(updated).IsEqualTo(string.Join(",", update.Select(static key => Convert.ToHexString(key.Config.Span))));
		await Assert.That(usableUpdated).IsTrue();
		await Assert.That(ring.HeldCount).IsEqualTo(1);

		void Fail(bool fails)
		{
			switch (failure)
			{
				case "as it is read":
					time.Fails = fails;
					break;
				case "as it creates the timer":
					time.FailsToCreateTimers = fails;
					break;
				default:
					time.FailsToSetTimers = fails;
					break;
			}
		}

		static bool IsUsable(EchServerKey key)
		{
			return key.TryCopyPrivateKey(new byte[key.Kem.PrivateKeyLength]);
		}
	}

	[Test]
	[Arguments(false)]
	[Arguments(true)]
	public async Task ClockThatWaitsForAThreadThatUsesTheRing_AsAnUpdateOrItsTimerReadsIt_HoldsThatThreadNotUp(bool timer)
	{
		FailingClock time = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		Task<bool> countedInTime;
		if (timer)
		{
			// The timer destroys the removed key once its retention period for second ClientHellos expires.
			ring.Update([NextKey]);
			countedInTime = time.WaitAtTheNextReadingFor(() => _ = ring.HeldCount);
			time.Advance(TlsEncryptedClientHelloKeyRing.RetiredKeyLifetime);
		}
		else
		{
			countedInTime = time.WaitAtTheNextReadingFor(() => _ = ring.Count);
			ring.Update([NextKey]);
		}

		// The update and the timer read the application's clock before the lock of the ring, which every handshake takes for its keys, and take in under it only what the clock read, the update whole or not at all: read under it, the thread that the clock waits for would wait for the ring, which waits for the clock.
		await Assert.That(await countedInTime.WaitAsync(TimeSpan.FromSeconds(10))).IsTrue();
		await Assert.That(ring.HeldCount).IsEqualTo(timer ? 1 : 2);
	}

	[Test]
	public async Task DisposedRing_HoldsAndCountsNoKey()
	{
		TlsEncryptedClientHelloKeyRing ring = new([Key], new ManualTimeProvider());
		ring.Update([NextKey]);
		ring.Dispose();

		// Disposal erases every key, current and retired.
		await Assert.That(ring.Count).IsEqualTo(0);
		await Assert.That(ring.HeldCount).IsEqualTo(0);
	}

	[Test]
	public async Task DisposedRing_WhoseTimerFailsToStop_ErasesItsKeys_AndThenThrowsWhatTheClockThrew()
	{
		// The ring creates its timer for the key that an update leaves out, which still opens second ClientHellos for a while.
		FailingClock time = new();
		TlsEncryptedClientHelloKeyRing ring = new([Key], time);
		EchServerKey left = ring.Snapshot.Keys.Single();
		ring.Update([NextKey]);
		EchServerKey current = ring.Snapshot.Keys.Single();
		time.FailsToStopTimers = true;
		await Assert.That(ring.Dispose).ThrowsExactly<ClockFailure>();
		await Assert.That(ring.Dispose).ThrowsNothing();

		// What the application's clock throws as the timer of the ring stops reaches the caller once the keys are erased, those of the set and those that the update left out, rather than skip them: the ring reads as disposed from the first call on, so a second one, which does nothing, could not have made up for it.
		await Assert.That(left.TryCopyPrivateKey(new byte[left.Kem.PrivateKeyLength])).IsFalse();
		await Assert.That(current.TryCopyPrivateKey(new byte[current.Kem.PrivateKeyLength])).IsFalse();
		await Assert.That(ring.Snapshot.IsDisposed).IsTrue();
	}

	[Test]
	public async Task EmptyRing_OffersNoEch_AndStaysAClientFacingServer()
	{
		using TlsEncryptedClientHelloKeyRing ring = new([]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		(Exception? failure, _) = RunToFailure(client, server);

		// The server ignores the extension and sends no retry configs, which tells the client that ECH is disabled; it stays the client-facing server, which refuses an inner encrypted_client_hello, rather than turn into a backend of split mode.
		await Assert.That(AsDtlsException(failure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(AsDtlsException(failure)?.EncryptedClientHelloRetryConfigList.Length).IsEqualTo(0);
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsFalse();
		using DtlsConfiguration settingsHolder = DtlsConfiguration.CreateServer(Serving(ring));
		ContextSettings settings = settingsHolder.AcquireSettings();
		try
		{
			await Assert.That(settings.IsEchClientFacing).IsTrue();
			await Assert.That(settings.EchKeysForFirstHello().Keys).IsEmpty();
		}
		finally
		{
			settings.Release();
		}
	}

	[Test]
	public async Task DisposedRing_FailsHandshakesThatOfferEch_RatherThanGoOnWithout()
	{
		TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		ring.Dispose();
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		(_, Exception? failure) = RunToFailure(client, server);

		await Assert.That(AsDtlsException(failure)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9849-7.1.1-4")]
	[Arguments("accepted")]
	[Arguments("rejected")]
	public async Task RingDisposedAfterAStatelessHelloRetryRequest_FailsTheSecondClientHelloOuter(string ech)
	{
		TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ech is "accepted" ? ConfigList : StaleConfigList));
		using DtlsEngine client = StatelessRetry(clientContext, serverContext, out byte[] helloRetryRequest);

		// The ring goes between the HelloRetryRequest and the second ClientHello, which a new session takes from DtlsListener.
		ring.Dispose();
		HandshakeEdits.Receive(client, [helloRetryRequest]);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });
		(_, Exception? failure) = DriveToFailure(Pump(client, server), client, server, SessionPump.Drain(client));

		// As a first ClientHelloOuter fails once the ring is disposed, rather than go on without ECH, whatever the cookie says of the first.
		await Assert.That(AsDtlsException(failure)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9849-7.1.1-4")]
	[Arguments(TestProtocol.Tls13, "accepted")]
	[Arguments(TestProtocol.Tls13, "rejected")]
	[Arguments(TestProtocol.Dtls13, "accepted")]
	[Arguments(TestProtocol.Dtls13, "rejected")]
	public async Task RingDisposedAfterTheSessionsHelloRetryRequest_FailsTheSecondClientHelloOuter(TestProtocol protocol, string ech)
	{
		DtlsServerOptions serverOptions = RetryingServerOptions(protocol);
		using TlsEncryptedClientHelloKeyRing ring = serverOptions.EncryptedClientHelloKeys ?? throw new InvalidOperationException("No ring.");
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ech is "accepted" ? ConfigList : StaleConfigList, protocol), serverOptions);
		(_, byte[] second) = FirstAndSecondClientHello(peers);

		// The session that sent the HelloRetryRequest took the keys of the first ClientHello, whose retry configs it could still send.
		ring.Dispose();
		Exception? failure = ProtocolTransports.Capture(() => peers.DeliverTo(peers.Server, [second]));

		await Assert.That(AsDtlsException(failure)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9849-7.1.1-4")]
	public async Task RingDisposedWhileTheSecondClientHelloWaitsForItsConfiguration_FailsTheHandshake()
	{
		TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(StaleConfigList));
		using DtlsEngine client = StatelessRetry(clientContext, serverContext, out byte[] helloRetryRequest);
		HandshakeEdits.Receive(client, [helloRetryRequest]);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });
		SessionPump pump = new(client, server)
		{
			SelectConfiguration = session =>
			{
				// The second ClientHello was rejected while the ring held keys; its retry configs come from the ring once a context is selected.
				ring.Dispose();
				return Select(session);
			}
		};
		(_, Exception? failure) = DriveToFailure(pump, client, server, SessionPump.Drain(client));

		// An empty encrypted_client_hello in its place would be no ECHConfigList, which the client could not read.
		await Assert.That(AsDtlsException(failure)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9849-7.1-8")]
	[Covers("9849-7.1.1-4")]
	[Arguments(TestProtocol.Tls13, false)]
	[Arguments(TestProtocol.Tls13, true)]
	[Arguments(TestProtocol.Dtls13, false)]
	[Arguments(TestProtocol.Dtls13, true)]
	public async Task RingDisposedWhileTheSessionWaitsForTheConfigurationOfARejectedEch_FailsTheHandshake(TestProtocol protocol, bool helloRetryRequest)
	{
		// The session took the keys for its first ClientHello, and answers it with a HelloRetryRequest of its own, or, with the group of the client's key share and no cookie exchange, with a ServerHello; either way it rejects the stale config while the ring holds keys.
		DtlsServerOptions serverOptions = helloRetryRequest ? RetryingServerOptions(protocol) : ServerOptions(protocol, cookieRequired: false, groups: [TlsKeyExchangeGroup.X25519]);
		using TlsEncryptedClientHelloKeyRing ring = serverOptions.EncryptedClientHelloKeys ?? throw new InvalidOperationException("No ring.");
		int selections = 0;
		using ProtocolPeers peers = new(protocol, ClientOptions(StaleConfigList, protocol), serverOptions)
		{
			SelectConfiguration = server =>
			{
				// The ring goes while the session waits for the configuration of the server name, which comes before the retry configs are sent.
				++selections;
				ring.Dispose();
				return Select(server);
			}
		};

		(Exception? client, Exception? server) = RunToFailure(peers);

		// The keys that the session took for its first ClientHello are erased, so it fails as for a ring disposed before, rather than send their configs as retry configs, which the client would take to connect again with.
		await Assert.That(selections).IsEqualTo(1);
		await Assert.That(AsDtlsException(server)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(AsDtlsException(client)?.Error).IsEqualTo(TlsError.AlertReceived);
		await Assert.That(AsDtlsException(client)?.Alert).IsEqualTo(TlsAlertDescription.InternalError);
		await Assert.That(peers.Client.IsHandshakeComplete).IsFalse();
	}

	[Test]
	[Covers("9849-7.1-8")]
	[Covers("9849-7.1.1-4")]
	[MatrixDataSource]
	public async Task RingUpdatedWhileTheSessionWaitsForTheConfigurationOfARejectedEch_SendsTheRetryConfigsOfTheCurrentSet(
		[Matrix(TestProtocol.Tls13, TestProtocol.Dtls13)] TestProtocol protocol,
		[Matrix(false, true)] bool helloRetryRequest,
		[Matrix("replaced", "emptied", "destroyed")] string update)
	{
		// The session took the keys for its first ClientHello, and answers it with a HelloRetryRequest of its own, or, with the group of the client's key share and no cookie exchange, with a ServerHello; either way it rejects the stale config while the ring holds the key.
		DtlsServerOptions serverOptions = helloRetryRequest ? RetryingServerOptions(protocol) : ServerOptions(protocol, cookieRequired: false, groups: [TlsKeyExchangeGroup.X25519]);
		serverOptions.EncryptedClientHelloKeys?.Dispose();
		ManualTimeProvider ringTime = new();
		using TlsEncryptedClientHelloKeyRing ring = new([Key], ringTime);
		serverOptions.EncryptedClientHelloKeys = ring;
		int held = -1;
		using ProtocolPeers peers = new(protocol, ClientOptions(StaleConfigList, protocol), serverOptions)
		{
			SelectConfiguration = server =>
			{
				// The update comes while the session waits for the configuration of the server name, which comes before the retry configs are sent; the ring holds the key that it leaves out, retired, for two minutes.
				ring.Update(update is "emptied" ? [] : [NextKey]);
				if (update is "destroyed")
				{
					ringTime.Advance(TimeSpan.FromMinutes(3));
				}

				held = ring.HeldCount;
				return Select(server);
			}
		};

		(Exception? client, _) = RunToFailure(peers);

		// RFC 9849, Section 7.1: the retry configs carry "up-to-date keys", which the client connects again with: those of the set as they go out, rather than those of the keys that the session took, which the update left out.
		// An emptied ring leaves the server with no ECHConfigs, and the rejection with none.
		byte[] expected = update is "emptied" ? [] : TlsEncryptedClientHelloKey.CreateConfigList([NextKey]);
		// Replaced, the ring holds the next key and the retired one; emptied, the retired one; and once that is destroyed, the next key alone.
		await Assert.That(held).IsEqualTo(update is "replaced" ? 2 : 1);
		await Assert.That(AsDtlsException(client)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(Convert.ToHexString(AsDtlsException(client)?.EncryptedClientHelloRetryConfigList.ToArray() ?? [0])).IsEqualTo(Convert.ToHexString(expected));
	}

	[Test]
	[Covers("9849-7.1.1-4")]
	public async Task RingEmptiedAfterAStatelessHelloRetryRequest_RejectsWithoutRetryConfigs()
	{
		using TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(StaleConfigList));
		using DtlsEngine client = StatelessRetry(clientContext, serverContext, out byte[] helloRetryRequest);

		// The update to no keys comes within the cookie period, whose first ClientHellos still decrypt with the key; the server has no ECHConfigs to send all the same, as the retry configs follow the ring as they go out.
		ring.Update([]);
		HandshakeEdits.Receive(client, [helloRetryRequest]);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });
		(Exception? failure, _) = DriveToFailure(Pump(client, server), client, server, SessionPump.Drain(client));

		// The rejection goes on as the HelloRetryRequest began it, and carries no retry configs, as that of a server without ECH: the client takes ECH to be disabled (RFC 9849, Section 6.1.6), rather than fail to read an empty extension.
		await Assert.That(AsDtlsException(failure)?.Error).IsEqualTo(TlsError.EncryptedClientHelloRejected);
		await Assert.That(AsDtlsException(failure)?.EncryptedClientHelloRetryConfigList.Length).IsEqualTo(0);
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsFalse();
	}

	[Test]
	[CoversIndirectly("9849-7.1-6")]
	[Arguments(TestProtocol.Tls13)]
	[Arguments(TestProtocol.Dtls13)]
	public async Task RingDisposedWhileAFirstClientHelloDecrypts_LeavesTheDecryptionItsKey(TestProtocol protocol)
	{
		// The group of the client's key share, so that no HelloRetryRequest asks for a second ClientHello, which the disposed ring would fail.
		DtlsServerOptions serverOptions = ServerOptions(protocol, cookieRequired: false, groups: [TlsKeyExchangeGroup.X25519]);
		using TlsEncryptedClientHelloKeyRing ring = serverOptions.EncryptedClientHelloKeys ?? throw new InvalidOperationException("No ring.");
		EchServerKey key = ring.Snapshot.Keys.Single();
		DisposeWhenTaken(ring, key);
		using ProtocolPeers peers = Peers(protocol, ClientOptions(ConfigList, protocol), serverOptions);

		peers.Handshake();

		// The ring erased the key in place while the handshake held it, outside the ring's lock: the decryption that had taken the key goes on with its own copy, rather than decrypt with zeros and reject the ECH.
		await Assert.That(key.TryCopyPrivateKey(new byte[key.Kem.PrivateKeyLength])).IsFalse();
		await Assert.That(peers.Server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(peers.Client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	[Test]
	[CoversIndirectly("9849-7.1.1-3")]
	public async Task RingDisposedWhileASecondClientHelloDecrypts_LeavesTheDecryptionItsKey()
	{
		TlsEncryptedClientHelloKeyRing ring = new([Key]);
		using DtlsConfiguration serverContext = DtlsConfiguration.CreateServer(Serving(ring));
		using DtlsConfiguration clientContext = DtlsConfiguration.CreateClient(ClientOptions(ConfigList));
		using DtlsEngine client = StatelessRetry(clientContext, serverContext, out byte[] helloRetryRequest);
		EchServerKey key = ring.Snapshot.Keys.Single();
		DisposeWhenTaken(ring, key);
		HandshakeEdits.Receive(client, [helloRetryRequest]);
		using DtlsEngine server = new(serverContext, new DtlsEngineOptions { RemoteAddress = Address });

		Drive(Pump(client, server), client, server, SessionPump.Drain(client));

		// The second ClientHelloInner opens with the copy of the key that the session took from the ring before the ring erased it.
		await Assert.That(key.TryCopyPrivateKey(new byte[key.Kem.PrivateKeyLength])).IsFalse();
		await Assert.That(server.IsHandshakeComplete).IsTrue();
		await Assert.That(server.IsEncryptedClientHelloAccepted).IsTrue();
		await Assert.That(client.IsEncryptedClientHelloAccepted).IsTrue();
	}

	/// <summary>Has the next decryption with <paramref name="key" /> dispose the ring once it has taken the key and left the lock.</summary>
	private static void DisposeWhenTaken(TlsEncryptedClientHelloKeyRing ring, EchServerKey key)
	{
		key.KeyTaken = () =>
		{
			key.KeyTaken = null;
			ring.Dispose();
		};
	}

	/// <summary>Memory that runs a callback the first time its span is read, so that something happens while the code that reads it runs.</summary>
	private sealed class CallbackMemory(byte[] bytes, Action callback) : MemoryManager<byte>
	{
		public bool Called { get; private set; }

		public override Span<byte> GetSpan()
		{
			if (!Called)
			{
				Called = true;
				callback();
			}

			return bytes;
		}

		public override MemoryHandle Pin(int elementIndex = 0)
		{
			throw new NotSupportedException();
		}

		public override void Unpin()
		{
		}

		protected override void Dispose(bool disposing)
		{
		}
	}

	/// <summary>The ECHConfigList of a key that the server does not hold, which it rejects as a stale config.</summary>
	private static byte[] StaleConfigList { get; } = TlsEncryptedClientHelloKey.CreateConfigList([TlsEncryptedClientHelloKey.Generate(PublicName, 9)]);

	/// <summary>Delivers datagrams until the handshake fails and returns each peer's exception.</summary>
	private static (Exception? Client, Exception? Server) DriveToFailure(SessionPump pump, DtlsEngine client, DtlsEngine server, List<byte[]> toServer)
	{
		Exception? failure = ProtocolTransports.Capture(() => Drive(pump, client, server, toServer));
		if (failure is null)
		{
			return (null, null);
		}

		bool clientFailed = client.Core.IsFaulted;
		DtlsEngine failed = clientFailed ? client : server;
		DtlsEngine other = clientFailed ? server : client;
		Exception? second = ProtocolTransports.Capture(() => SessionPump.Receive(other, SessionPump.Drain(failed)));
		return clientFailed ? (failure, second) : (second, failure);
	}

	/// <summary>Server options whose ECH keys are those of <paramref name="ring" />, which route the handshake to the context of the server name.</summary>
	private static DtlsServerOptions Serving(TlsEncryptedClientHelloKeyRing ring)
	{
		return new DtlsServerOptions { EncryptedClientHelloKeys = ring };
	}

	/// <summary>Runs a handshake and tells whether the server accepted the client's ECH; a rejection ends the client's handshake.</summary>
	private bool Accepts(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
	{
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		(Exception? failure, _) = RunToFailure(client, server);
		return failure is null && server.IsEncryptedClientHelloAccepted && client.IsEncryptedClientHelloAccepted;
	}

	/// <summary>Runs a handshake of a client whose config the server rejects, and returns the retry configs that the client fails with.</summary>
	private byte[] RetryConfigsFor(DtlsConfiguration clientContext, DtlsConfiguration serverContext)
	{
		using DtlsEngine client = new(clientContext);
		using DtlsEngine server = new(serverContext);
		(Exception? failure, _) = RunToFailure(client, server);
		return AsDtlsException(failure) is { Error: TlsError.EncryptedClientHelloRejected } rejected ? rejected.EncryptedClientHelloRetryConfigList.ToArray() : throw new InvalidOperationException($"The server did not reject ECH: {failure}");
	}

	/// <summary>The lock under which a configuration takes the set of ECH keys of a cookie period (<see cref="ContextSettings.EchKeysForFirstHello()" />).</summary>
	private static Lock EchPeriodLock(DtlsConfiguration serverContext)
	{
		ContextSettings settings = serverContext.AcquireSettings();
		try
		{
			return (Lock)(typeof(ContextSettings).GetField("_echSync", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(settings) ?? throw new InvalidOperationException("No lock of the ECH keys."));
		}
		finally
		{
			settings.Release();
		}
	}

	/// <summary>Runs <paramref name="call" /> on a thread of its own, and returns once the thread waits, as for a lock that another thread holds, or the call ended.</summary>
	private static Task<T> RunUntilItWaits<T>(Func<T> call)
	{
		Thread? thread = null;
		using ManualResetEventSlim started = new();
		Task<T> run = Task.Factory.StartNew(() =>
		{
			thread = Thread.CurrentThread;
			started.Set();
			return call();
		}, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
		started.Wait(Patience);
		if (thread is null || !SpinWait.SpinUntil(() => (thread.ThreadState & ThreadState.WaitSleepJoin) is not 0 || run.IsCompleted, Patience))
		{
			throw new TimeoutException("The call did not come to wait.");
		}

		return run;
	}

	/// <summary>
	/// A client that sent its first ClientHello, and the stateless HelloRetryRequest that answers it, which the client has not received.
	/// Each ClientHello goes in one datagram, as DtlsListener hands a session a second ClientHello whole once it verified its cookie.
	/// </summary>
	private static DtlsEngine StatelessRetry(DtlsConfiguration clientContext, DtlsConfiguration serverContext, out byte[] helloRetryRequest)
	{
		DtlsEngine client = new(clientContext, new DtlsEngineOptions { DatagramMtu = 4096 });
		try
		{
			client.Handshake([], out _);
			helloRetryRequest = Answer(serverContext, SessionPump.Drain(client).Single());
			return client;
		}
		catch
		{
			client.Dispose();
			throw;
		}
	}

	/// <summary>The key period of the cookie of a stateless HelloRetryRequest, which follows its scope in the cookie.</summary>
	private static uint CookiePeriodOf(byte[] helloRetryRequest)
	{
		ServerHello retry = ServerHello.Parse(ConformanceHandshake.PlaintextMessages([helloRetryRequest]).Single().Body);
		byte[] cookie = ExtensionCodec.ParseCookie(retry.FindExtension(ExtensionType.Cookie) ?? throw new InvalidOperationException("The HelloRetryRequest has no cookie."));
		return BinaryPrimitives.ReadUInt32BigEndian(cookie.AsSpan(1));
	}

	/// <summary>Delivers datagrams both ways until neither side sends more.</summary>
	private static void Drive(SessionPump pump, DtlsEngine client, DtlsEngine server, List<byte[]> toServer)
	{
		for (int round = 0; round < 32 && toServer.Count is not 0; ++round)
		{
			List<byte[]> toClient = pump.DeliverTo(server, toServer);
			toServer = pump.DeliverTo(client, toClient);
			if (toClient.Count is 0 && client.IsHandshakeComplete && server.IsHandshakeComplete)
			{
				break;
			}
		}
	}
}
