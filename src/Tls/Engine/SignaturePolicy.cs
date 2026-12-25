using CryptoBase.Abstractions.Signatures;
using Tls.Crypto;

namespace Tls.Engine;

/// <summary>Which signature schemes a configuration signs handshakes with, and which it accepts in the peer's handshakes and certificates.</summary>
/// <remarks>
/// A list of the options is the whole truth: no fallback, legacy code point or RFC 8998 suite adds to it.
/// The library's defaults stand in for a list that the options leave out.
/// </remarks>
internal sealed class SignaturePolicy
{
	private readonly bool _isServer;
	private readonly bool _offersShangMi;
	private readonly bool _prefersShangMi;

	/// <summary>Whether RFC 9963's legacy code points join the default list of the client's signatures.</summary>
	private readonly bool _allowsLegacy;

	private readonly TlsSignatureScheme[]? _local;
	private readonly Dictionary<ISignatureKey, TlsSignatureScheme[]>? _localByKey;
	private readonly TlsSignatureScheme[]? _accepted;
	private readonly TlsSignatureScheme[]? _acceptedInCertificates;

	/// <param name="options">The lists, which are copied.</param>
	/// <param name="protocols">The versions that the configuration enables.</param>
	/// <param name="suites">The cipher suites of the configuration.</param>
	/// <param name="credentials">What the configuration authenticates with.</param>
	/// <exception cref="ArgumentException">A list could never serve; ParamName is its option.</exception>
	public SignaturePolicy(TlsOptionsBase options, Versions protocols, CipherSuiteInfo[] suites, LocalCredential[] credentials)
	{
		_isServer = options is TlsServerOptionsBase;
		_allowsLegacy = options.AllowLegacyRsaPkcs1ClientSignatures;
		_offersShangMi = Array.Exists(suites, static suite => suite.IsShangMi);
		_prefersShangMi = CipherSuiteInfo.PrefersShangMi(suites);
		_local = Copy(options.LocalSignatureAlgorithms, nameof(options.LocalSignatureAlgorithms), options, takesLegacy: !_isServer);
		_accepted = Copy(options.AcceptedSignatureAlgorithms, nameof(options.AcceptedSignatureAlgorithms), options, takesLegacy: _isServer);
		_acceptedInCertificates = Copy(options.AcceptedCertificateSignatureAlgorithms, nameof(options.AcceptedCertificateSignatureAlgorithms), options, takesLegacy: false);
		if (options.LocalSignatureAlgorithmsByKey is { Count: > 0 } byKey)
		{
			_localByKey = new(byKey.Count, ReferenceEqualityComparer.Instance);
			foreach ((ISignatureKey key, List<TlsSignatureScheme> schemes) in byKey)
			{
				// A key may be usable only on a client. Its list never enables a legacy scheme on a server or overrides the configuration's list.
				Validate(schemes, nameof(options.LocalSignatureAlgorithmsByKey), options, takesLegacy: true);
				_localByKey.Add(key, _local is null ? [.. schemes.Where(scheme => !_isServer || !scheme.IsLegacy)] : Array.FindAll(_local, schemes.Contains));
			}
		}

		CheckLocal(protocols, credentials, resolvesPsks: options is TlsServerOptionsBase { PskKeyResolver: not null });
		CheckAccepted(protocols, options is TlsServerOptionsBase server && (server.ClientCertificateRequested || server.ClientCertificateRequired));
		CheckAcceptedInCertificates(protocols);
	}

	/// <summary>
	/// The schemes that every signature the peer's path relies on must be of, and the option that lists them; null when none does, as the defaults only guide the peer.
	/// </summary>
	//= 9846-4.3.3-5 9846-4.5.1.2-14
	public (TlsSignatureScheme[] Schemes, string Option)? RequiredOfCertificates => (_acceptedInCertificates, _accepted) switch
	{
		([], { } accepted) => (accepted, nameof(TlsOptionsBase.AcceptedSignatureAlgorithms)),
		([_, ..] accepted, _) => (accepted, nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms)),
		_ => null
	};

	/// <summary>The schemes that the peer's handshake signature may be of, as a ClientHello for <paramref name="protocols" /> or a CertificateRequest of that version lists them.</summary>
	/// <remarks>The legacy code points of RFC 9963 stay last, as a client uses them only when it must.</remarks>
	//= 8998-3.3.1.1-2 9155-2-1 9846-4.3.3-2 9846-4.3.3-6 9963-3-1 9963-3-3 9963-3-7
	public TlsSignatureScheme[] Accepted(Versions protocols)
	{
		if (_accepted is not null)
		{
			return ListFor(_accepted, protocols);
		}

		TlsSignatureScheme[] defaults = protocols switch
		{
			Versions.V12 => SignatureSchemes.Codes12,
			Versions.V13 => WithShangMi(SignatureSchemes.Codes13),
			_ => WithShangMi(SignatureSchemes.Codes)
		};
		return _isServer && _allowsLegacy && protocols is Versions.V13 ? [.. defaults, .. SignatureSchemes.LegacyCodes] : defaults;
	}

	/// <summary>The schemes of signature_algorithms_cert, or null to send none.</summary>
	//= 8998-3.3.1.1-3 9846-4.3.3-5 9846-4.3.3-6
	public TlsSignatureScheme[]? AcceptedInCertificates(Versions protocols)
	{
		return _acceptedInCertificates switch
		{
			null => protocols is Versions.V12 ? SignatureSchemes.Codes12 : WithShangMi(SignatureSchemes.Codes),
			[] => null,
			_ => ListFor(_acceptedInCertificates, protocols)
		};
	}

	/// <summary>Whether <paramref name="key" /> signs handshakes of any of <paramref name="protocols" /> with a scheme of this policy.</summary>
	public bool CanSign(CertificateKey key, Versions protocols)
	{
		return PreferencesFor(key).Any(scheme => SignatureSchemes.Fits(scheme, key, protocols));
	}

	/// <summary>How <paramref name="credential" /> signs for a peer that accepts <paramref name="accepted" />; null when it cannot.</summary>
	public SigningCredential? Select(LocalCredential credential, IReadOnlyList<TlsSignatureScheme> accepted, Versions protocol)
	{
		return SignatureSchemes.Select(PreferencesFor(credential.Key), accepted, credential.Key, protocol) is (var scheme, var fallback) ? new SigningCredential(credential, scheme, fallback) : null;
	}

	private IEnumerable<TlsSignatureScheme> PreferencesFor(CertificateKey key)
	{
		if (_localByKey is not null && _localByKey.TryGetValue(key.Key, out TlsSignatureScheme[]? schemes))
		{
			return schemes;
		}

		return _local ?? SignatureSchemes.PreferencesOf(key.KeyAlgorithm).Where(scheme => !scheme.IsLegacy || (_allowsLegacy && !_isServer));
	}

	/// <summary><paramref name="schemes" /> without those that sign 1.3 handshakes alone where only 1.2 is offered or negotiated.</summary>
	private static TlsSignatureScheme[] ListFor(TlsSignatureScheme[] schemes, Versions protocols)
	{
		return protocols is Versions.V12 ? Array.FindAll(schemes, static scheme => SignatureSchemes.SignsHandshakes(scheme, Versions.V12)) : schemes;
	}

	/// <summary><paramref name="defaults" /> with sm2sig_sm3 when an RFC 8998 suite is enabled (Section 3.3.1.1): first when the configuration prefers those suites, last otherwise.</summary>
	private TlsSignatureScheme[] WithShangMi(TlsSignatureScheme[] defaults)
	{
		return !_offersShangMi ? defaults : _prefersShangMi ? [.. SignatureSchemes.ShangMiCodes, .. defaults] : [.. defaults, .. SignatureSchemes.ShangMiCodes];
	}

	/// <summary>A copy of a list whose schemes the side and the protocol may use, each once; null for no list.</summary>
	private static TlsSignatureScheme[]? Copy(List<TlsSignatureScheme>? schemes, string name, TlsOptionsBase options, bool takesLegacy)
	{
		if (schemes is null)
		{
			return null;
		}

		Validate(schemes, name, options, takesLegacy);
		return [.. schemes];
	}

	private static void Validate(List<TlsSignatureScheme> schemes, string name, TlsOptionsBase options, bool takesLegacy)
	{
		for (int i = 0; i < schemes.Count; ++i)
		{
			TlsSignatureScheme scheme = schemes[i];
			if (!Enum.IsDefined(scheme))
			{
				throw new ArgumentOutOfRangeException(name, scheme, "Unsupported signature scheme.");
			}

			//= 9963-3-1
			if (scheme.IsLegacy && !takesLegacy)
			{
				throw new ArgumentException($"{scheme} signs a (D)TLS 1.3 client CertificateVerify alone (RFC 9963, Section 3), so only a client's LocalSignatureAlgorithms and a server's AcceptedSignatureAlgorithms may list it.", name);
			}

			//= 8998-3.2.1-C1
			if (scheme is TlsSignatureScheme.Sm2SigSm3 && !options.Protocols.Stream)
			{
				throw new ArgumentException("Sm2SigSm3 is for TLS 1.3 alone: RFC 8998 defines sm2sig_sm3 for the handshakes of TLS 1.3, with the identifier TLSv1.3+GM+Cipher+Suite, and not for DTLS.", name);
			}

			if (schemes.IndexOf(scheme) < i)
			{
				throw new ArgumentException($"{scheme} is listed twice.", name);
			}
		}
	}

	private void CheckLocal(Versions protocols, LocalCredential[] credentials, bool resolvesPsks)
	{
		const string name = nameof(TlsOptionsBase.LocalSignatureAlgorithms);
		if (_local is null)
		{
			return;
		}

		CheckLegacySwitch(!_isServer, name);
		if (!Signs(_local, protocols))
		{
			throw new ArgumentException("No listed scheme signs handshakes of an enabled version.", name);
		}

		// A client without credentials may get its certificate at CertificateRequested.
		if (credentials.Length is not 0 && !Array.Exists(credentials, credential => CanSign(credential.Key, protocols)))
		{
			throw new ArgumentException("No certificate or raw public key of the configuration signs with a listed scheme in an enabled version.", name);
		}

		if (!_isServer)
		{
			return;
		}

		// A server takes 1.3 with every client that offers it, so where it cannot sign, only a PSK completes the handshake.
		if (protocols.HasFlag(Versions.V13) && !resolvesPsks && !Array.Exists(credentials, credential => CanSign(credential.Key, Versions.V13)))
		{
			throw new ArgumentException("No certificate or raw public key of the configuration signs (D)TLS 1.3 handshakes with a listed scheme, so list another one, or disable (D)TLS 1.3.", name);
		}

		//= 8998-3.3.4-1
		CheckShangMi(_local, name, "3.3.4");
	}

	//= 9155-2-1 9155-2-2 9325-4.5-6 9846-4.3.3-2 9846-4.3.3-20
	private void CheckAccepted(Versions protocols, bool requestsCertificates)
	{
		const string name = nameof(TlsOptionsBase.AcceptedSignatureAlgorithms);
		if (_accepted is null)
		{
			return;
		}

		CheckLegacySwitch(_isServer, name);
		if (_accepted is [])
		{
			throw new ArgumentException("List at least one signature scheme: a ClientHello and a CertificateRequest for certificates carry signature_algorithms (RFC 9846, Sections 4.3.3 and 4.4.2; RFC 9155, Section 2).", name);
		}

		CheckShangMi(_accepted, name, SectionOnAccepted);
		if (protocols.HasFlag(Versions.V13) && !Signs(_accepted, Versions.V13))
		{
			throw new ArgumentException("A (D)TLS 1.3 peer signs CertificateVerify with no RSASSA-PKCS1-v1_5 scheme (RFC 9846, Section 4.3.3), so list another one, or disable (D)TLS 1.3.", name);
		}

		if (!protocols.HasFlag(Versions.V12))
		{
			return;
		}

		if (!_isServer && !Array.Exists(_accepted, SignatureSchemes.RequestsSha256In12))
		{
			throw new ArgumentException("A (D)TLS 1.2 client requests SHA-256 in signature_algorithms (RFC 9325, Section 4.5), so list a SHA-256 scheme, or disable (D)TLS 1.2.", name);
		}

		if (requestsCertificates && !Signs(_accepted, Versions.V12))
		{
			throw new ArgumentException("No listed scheme signs a (D)TLS 1.2 client's CertificateVerify, so list another one, or disable (D)TLS 1.2.", name);
		}
	}

	private void CheckAcceptedInCertificates(Versions protocols)
	{
		const string name = nameof(TlsOptionsBase.AcceptedCertificateSignatureAlgorithms);
		if (_acceptedInCertificates is null or [])
		{
			return;
		}

		CheckShangMi(_acceptedInCertificates, name, SectionOnAccepted);
		if (protocols is Versions.V12 && !Signs(_acceptedInCertificates, Versions.V12))
		{
			throw new ArgumentException("Every listed scheme signs (D)TLS 1.3 handshakes alone, and this configuration enables (D)TLS 1.2 alone, so list another one, or enable (D)TLS 1.3.", name);
		}
	}

	private static bool Signs(TlsSignatureScheme[] schemes, Versions protocols)
	{
		return Array.Exists(schemes, scheme => SignatureSchemes.SignsHandshakes(scheme, protocols));
	}

	/// <summary>The switch extends the default list alone, so it and a list for the same signatures contradict each other.</summary>
	private void CheckLegacySwitch(bool signaturesOfTheClient, string name)
	{
		if (_allowsLegacy && signaturesOfTheClient)
		{
			throw new ArgumentException($"{name} says which schemes the client's signatures may be of, so list RFC 9963's legacy ones in it instead of setting AllowLegacyRsaPkcs1ClientSignatures.", name);
		}
	}

	/// <summary>The section of RFC 8998 on the schemes that the ClientHello or the CertificateRequest lists.</summary>
	private string SectionOnAccepted => _isServer ? "3.3.2" : "3.3.1.1";

	/// <summary>The handshakes of RFC 8998 suites sign with sm2sig_sm3 alone, so every list has it, as <paramref name="section" /> requires.</summary>
	//= 8998-3.3.1.1-2 8998-3.3.1.1-3 8998-3.3.2-2
	private void CheckShangMi(TlsSignatureScheme[] schemes, string name, string section)
	{
		if (_offersShangMi && !schemes.Contains(TlsSignatureScheme.Sm2SigSm3))
		{
			throw new ArgumentException($"TLS_SM4_GCM_SM3 and TLS_SM4_CCM_SM3 sign with sm2sig_sm3 alone, so {name} must list Sm2SigSm3 with them (RFC 8998, Section {section}).", name);
		}
	}
}
