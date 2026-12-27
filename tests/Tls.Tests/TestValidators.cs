using CryptoBase.Signatures;
using CryptoBase.X509;
using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;

namespace Tls.Tests;

internal static class TestValidators
{
	/// <summary>Uses the leaf presented by each peer as its own trust anchor.</summary>
	public static ICertificateValidator AcceptAny { get; } = new Delegating(static context => TrustItself(context.PresentedCertificates[0]));

	/// <summary>Validates through the platform with <paramref name="roots" /> as the only trust anchors, without revocation checks or certificate downloads.</summary>
	public static ICertificateValidator Trusting(params X509Certificate2[] roots)
	{
		return new PlatformCertificateValidator(Policy(roots));
	}

	public static TrustAnchorCertificateValidator TrustAnchor(params Certificate[] certificates)
	{
		return new TrustAnchorCertificateValidator(certificates, static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo));
	}

	/// <summary>Trusts Merkle Tree CAs, and no landmark of theirs until <see cref="TrustAnchorCertificateValidator.TryUpdateLandmarks" />.</summary>
	/// <remarks>Once it knows the landmark that holds a certificate, it accepts the standalone one too without a look at its signatures.</remarks>
	public static TrustAnchorCertificateValidator TrustAnchor(params MerkleTreeAuthority[] authorities)
	{
		return new TrustAnchorCertificateValidator(authorities.Select(static authority => new TrustAnchor(authority)), static subjectPublicKeyInfo => SignatureKey.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo));
	}

	/// <summary>A chain policy with <paramref name="roots" /> as the only trust anchors, without revocation checks or certificate downloads.</summary>
	public static X509ChainPolicy Policy(params X509Certificate2[] roots)
	{
		X509ChainPolicy policy = new() { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true };
		policy.CustomTrustStore.AddRange(roots);
		return policy;
	}

	/// <summary>The result of a validator that pins <paramref name="certificate" />.</summary>
	public static CertificateValidationResult TrustItself(Certificate certificate)
	{
		return CertificateValidationResult.Create([], [certificate], CertificatePathEnd.TrustAnchor);
	}

	public sealed class Delegating(Func<CertificateValidationContext, CertificateValidationResult> validate) : ICertificateValidator
	{
		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return ValueTask.FromResult(validate(context));
		}
	}

	/// <summary>Waits until its token is canceled, as a validator waiting on a slow revocation server would, and reports when it starts and stops.</summary>
	public sealed class Stopping : ICertificateValidator
	{
		private readonly TaskCompletionSource _validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _stopped = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public Task Validating => _validating.Task;

		public Task Stopped => _stopped.Task;

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			_validating.TrySetResult();
			try
			{
				await Task.Delay(Timeout.Infinite, cancellationToken);
			}
			finally
			{
				_stopped.TrySetResult();
			}

			throw new UnreachableException();
		}
	}

	/// <summary>Waits until <see cref="Release" />, then throws <paramref name="failure" />, as a validator that fails in its own time.</summary>
	public sealed class Gated(Exception failure) : ICertificateValidator
	{
		private readonly TaskCompletionSource _validating = new(TaskCreationOptions.RunContinuationsAsynchronously);
		private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

		public Task Validating => _validating.Task;

		/// <summary>Has the waiting validation, and every later one, throw.</summary>
		public void Release()
		{
			_released.TrySetResult();
		}

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			_validating.TrySetResult();
			await _released.Task.WaitAsync(cancellationToken);
			throw failure;
		}
	}

	public sealed class Recording(ICertificateValidator inner) : ICertificateValidator
	{
		private readonly List<CertificateValidationContext> _contexts = [];

		public bool UsesStapledOcspResponse => inner.UsesStapledOcspResponse;

		public List<CertificateValidationContext> Contexts
		{
			get
			{
				lock (_contexts)
				{
					return [.. _contexts];
				}
			}
		}

		public IReadOnlyList<TrustAnchorId> GetTrustAnchorIds(DateTimeOffset time)
		{
			return inner.GetTrustAnchorIds(time);
		}

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			lock (_contexts)
			{
				_contexts.Add(context);
			}

			return inner.ValidateAsync(context, cancellationToken);
		}
	}

	/// <summary>Validates with <paramref name="inner" />, names the trust anchors that <paramref name="name" /> gives, and records the times that it was asked for them at.</summary>
	public sealed class Naming(ICertificateValidator inner, Func<DateTimeOffset, IReadOnlyList<TrustAnchorId>> name) : ICertificateValidator
	{
		private readonly List<DateTimeOffset> _times = [];

		public List<DateTimeOffset> Times
		{
			get
			{
				lock (_times)
				{
					return [.. _times];
				}
			}
		}

		public IReadOnlyList<TrustAnchorId> GetTrustAnchorIds(DateTimeOffset time)
		{
			lock (_times)
			{
				_times.Add(time);
			}

			return name(time);
		}

		public ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return inner.ValidateAsync(context, cancellationToken);
		}
	}

	/// <summary>Validates with <paramref name="inner" />, then lets <paramref name="decide" /> keep or replace its result.</summary>
	public sealed class Wrapping(ICertificateValidator inner, Func<CertificateValidationContext, CertificateValidationResult, CertificateValidationResult> decide) : ICertificateValidator
	{
		public IReadOnlyList<TrustAnchorId> GetTrustAnchorIds(DateTimeOffset time)
		{
			return inner.GetTrustAnchorIds(time);
		}

		public async ValueTask<CertificateValidationResult> ValidateAsync(CertificateValidationContext context, CancellationToken cancellationToken = default)
		{
			return decide(context, await inner.ValidateAsync(context, cancellationToken).ConfigureAwait(false));
		}
	}
}
