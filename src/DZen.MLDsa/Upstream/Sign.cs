// MIT License
// 
// Copyright (c) 2024 Peter Dennis Bartok 
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

// Ported from the reference implementation found at https://www.pq-crystals.org/dilithium/

using System;
using System.Diagnostics;
using System.Security.Cryptography;

using Shake256 = PQnet.Digest.Shake256;

namespace PQnet {
	internal abstract partial class MlDsaBase {
		/*************************************************
		* Name:        crypto_sign_keypair
		*
		* Description: Generates public and private key.
		*
		* Arguments:   - uint8_t *pk: pointer to output public key (allocated
		*                             array of CRYPTO_PUBLICKEYBYTES bytes)
		*              - uint8_t *sk: pointer to output private key (allocated
		*                             array of CRYPTO_SECRETKEYBYTES bytes)
		*
		* Returns 0 (success)
		**************************************************/
		internal bool ml_keygen(out byte[] pk, out byte[] sk, byte[] seed = null) {
			if (seed != null) {
				return ml_keygen(out pk, out sk, seed.AsSpan());
			}
			Span<byte> randomSeed = stackalloc byte[SeedBytes];
			try {
				RandomNumberGenerator.Fill(randomSeed);
				return ml_keygen(out pk, out sk, randomSeed);
			} finally {
				CryptographicOperations.ZeroMemory(randomSeed);
			}
		}

		internal bool ml_keygen(out byte[] pk, out byte[] sk, ReadOnlySpan<byte> seed) {
			if (seed.Length != SeedBytes) {
				pk = null;
				sk = null;
				return false;
			}
			pk = null;
			sk = null;
			Span<byte> seedbuf = stackalloc byte[(2 * SeedBytes) + CrhBytes];
			Span<byte> tr = stackalloc byte[TrBytes];
			PolyVecL[] mat = null;
			PolyVecL s1 = null, s1hat = null;
			PolyVecK s2 = null, t1 = null, t0 = null;
			byte[] generatedPk = null, generatedSk = null;
			bool completed = false;
			using var shake256 = new Shake256();
			try {
				mat = new PolyVecL[K];
				for (int i = 0; i < K; i++) {
					mat[i] = new PolyVecL(L, N);
				}

				seed.CopyTo(seedbuf);
				seedbuf[SeedBytes + 0] = (byte)K;
				seedbuf[SeedBytes + 1] = (byte)L;
				shake256.Hash(seedbuf, seedbuf.Length, seedbuf, SeedBytes + 2);
				ReadOnlySpan<byte> rho = seedbuf[..SeedBytes];
				ReadOnlySpan<byte> rhoprime = seedbuf.Slice(SeedBytes, CrhBytes);
				ReadOnlySpan<byte> key = seedbuf.Slice(SeedBytes + CrhBytes, SeedBytes);

				/* Expand matrix */
				polyvec_matrix_expand(mat, rho);

				/* Sample short vectors s1 and s2 */
				s1 = new PolyVecL(L, N);
				s2 = new PolyVecK(K, N);
				polyvecl_uniform_eta(s1, rhoprime, 0);
				polyveck_uniform_eta(s2, rhoprime, (ushort)L);

				/* Matrix-vector multiplication */
				t0 = new PolyVecK(K, N);
				t1 = new PolyVecK(K, N);
				s1hat = s1.Clone();
				polyvecl_ntt(s1hat);
				polyvec_matrix_pointwise_montgomery(t1, mat, s1hat);
				polyveck_reduce(t1);
				polyveck_invntt_tomont(t1);

				/* Add error vector s2 */
				polyveck_add(t1, t1, s2);

				/* Extract t1 and write public key */
				polyveck_caddq(t1);
				polyveck_power2round(t1, t0, t1);
				generatedPk = new byte[PublicKeyBytes];
				pack_pk(generatedPk, rho, t1);

				/* Compute H(rho, t1) and write secret key */
				shake256.Hash(tr, TrBytes, generatedPk, PublicKeyBytes);
				generatedSk = new byte[PrivateKeyBytes];
				pack_sk(generatedSk, rho, tr, key, t0, s1, s2);
				pk = generatedPk;
				sk = generatedSk;
				completed = true;

				return true;
			} finally {
				CryptographicOperations.ZeroMemory(seedbuf);
				CryptographicOperations.ZeroMemory(tr);
				if (mat != null) {
					foreach (PolyVecL row in mat) {
						row?.Clear();
					}
				}
				s1?.Clear();
				s1hat?.Clear();
				s2?.Clear();
				t1?.Clear();
				t0?.Clear();
				if (!completed && generatedSk != null) {
					CryptographicOperations.ZeroMemory(generatedSk);
				}
			}
		}

		internal bool ml_derive_public(ReadOnlySpan<byte> sk, out byte[] pk) {
			bool canonicalEta = DerivePublicComponents(sk, out pk, out _);
			if (!canonicalEta) {
				CryptographicOperations.ZeroMemory(pk);
				pk = null;
				throw new ArgumentException("Private key contains non-canonical eta coefficients.");
			}
			return true;
		}

		internal bool ml_validate_private_key(ReadOnlySpan<byte> sk) {
			bool canonicalEta = DerivePublicComponents(sk, out byte[] derivedPk, out bool t0Matches);
			Span<byte> derivedTr = stackalloc byte[TrBytes];
			try {
				using var shake256 = new Shake256();
				shake256.Hash(derivedTr, TrBytes, derivedPk, PublicKeyBytes);
				int invalid = canonicalEta ? 0 : 1;
				invalid |= t0Matches ? 0 : 1;
				invalid |= CryptographicOperations.FixedTimeEquals(
					derivedTr, sk.Slice(2 * SeedBytes, TrBytes)) ? 0 : 1;
				return invalid == 0;
			} finally {
				CryptographicOperations.ZeroMemory(derivedTr);
				CryptographicOperations.ZeroMemory(derivedPk);
			}
		}

		private bool DerivePublicComponents(ReadOnlySpan<byte> sk, out byte[] pk, out bool t0Matches) {
			pk = null;
			t0Matches = false;
			ReadOnlySpan<byte> rho = sk[..SeedBytes];
			PolyVecL[] mat = null;
			PolyVecL s1 = null;
			PolyVecK s2 = null, storedT0 = null, derivedT0 = null, t1 = null;
			bool canonicalEta = false;

			try {
				mat = new PolyVecL[K];
				for (int i = 0; i < K; i++) {
					mat[i] = new PolyVecL(L, N);
				}

				storedT0 = new PolyVecK(K, N);
				derivedT0 = new PolyVecK(K, N);
				s1 = new PolyVecL(L, N);
				s2 = new PolyVecK(K, N);
				t1 = new PolyVecK(K, N);

				canonicalEta = unpack_sk(storedT0, s1, s2, sk);

				polyvec_matrix_expand(mat, rho);
				polyvecl_ntt(s1);
				polyvec_matrix_pointwise_montgomery(t1, mat, s1);
				polyveck_reduce(t1);
				polyveck_invntt_tomont(t1);
				polyveck_add(t1, t1, s2);
				polyveck_caddq(t1);
				polyveck_power2round(t1, derivedT0, t1);

				int t0Difference = 0;
				for (int i = 0; i < K; i++) {
					for (int j = 0; j < N; j++) {
						t0Difference |= storedT0.vec[i].coeffs[j] ^ derivedT0.vec[i].coeffs[j];
					}
				}
				t0Matches = t0Difference == 0;

				pk = new byte[PublicKeyBytes];
				pack_pk(pk, rho, t1);
				return canonicalEta;
			} finally {
				if (mat != null) {
					foreach (PolyVecL row in mat) {
						row?.Clear();
					}
				}
				s1?.Clear();
				s2?.Clear();
				storedT0?.Clear();
				derivedT0?.Clear();
				t1?.Clear();
			}
		}

		/*************************************************
		* Name:        crypto_sign_signature_internal
		*
		* Description: Computes signature. Internal API.
		*
		* Arguments:   - uint8_t *sig:   pointer to output signature (of length CRYPTO_BYTES)
		*              - size_t *siglen: pointer to output length of signature
		*              - uint8_t *m:     pointer to message to be signed
		*              - size_t mlen:    length of message
		*              - uint8_t *pre:   pointer to prefix string
		*              - size_t prelen:  length of prefix string
		*              - uint8_t *rnd:   pointer to random seed
		*              - uint8_t *sk:    pointer to bit-packed secret key
		*
		* Returns 0 (success)
		**************************************************/
		internal int ml_sign_internal(out byte[] sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> pre, ReadOnlySpan<byte> rnd, ReadOnlySpan<byte> sk) {
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				ComputeMu(shake256, mu, sk.Slice(2 * SeedBytes, TrBytes), m, pre);
				sig = new byte[SignatureBytes];
				return SignMessageDigest(shake256, sig, mu, rnd, sk);
			} finally {
				CryptographicOperations.ZeroMemory(mu);
			}
		}

		private static void ComputeMu(Shake256 shake256, Span<byte> mu, ReadOnlySpan<byte> tr, ReadOnlySpan<byte> message,
			ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> context = default, ReadOnlySpan<byte> oid = default) {
			shake256.Init();
			shake256.Absorb(tr);
			shake256.Absorb(prefix);
			shake256.Absorb(context);
			shake256.Absorb(oid);
			shake256.Absorb(message);
			shake256.Squeeze(mu);
		}

		/*************************************************
* Name:        crypto_sign_signature_internal
*
* Description: Computes signature. Internal API.
*
* Arguments:   - uint8_t *sig:   pointer to output signature (of length CRYPTO_BYTES)
*              - size_t *siglen: pointer to output length of signature
*              - uint8_t *m:     pointer to message to be signed
*              - size_t mlen:    length of message
*              - uint8_t *pre:   pointer to prefix string
*              - size_t prelen:  length of prefix string
*              - uint8_t *rnd:   pointer to random seed
*              - uint8_t *sk:    pointer to bit-packed secret key
*
* Returns 0 (success)
**************************************************/
		internal int ml_sign_internal(out byte[] sig, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> rnd, ReadOnlySpan<byte> sk) {
			sig = new byte[SignatureBytes];
			using var shake256 = new Shake256();
			return SignMessageDigest(shake256, sig, mu, rnd, sk);
		}

		private int SignMessageDigest(Shake256 shake256, Span<byte> sig, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> rnd, ReadOnlySpan<byte> sk) {
			uint n;
			ReadOnlySpan<byte> rho = sk[..SeedBytes];
			ReadOnlySpan<byte> key = sk.Slice(SeedBytes, SeedBytes);
			Span<byte> rhoprime = stackalloc byte[CrhBytes];
			int nonce = 0;
			PolyVecL[] mat = null;
			PolyVecL s1 = null, y = null, z = null;
			PolyVecK t0 = null, s2 = null, w1 = null, w0 = null, h = null;
			Poly cp = null;

			Debug.Assert(rnd.Length == RndBytes);
			Debug.Assert(sig.Length == SignatureBytes);

			try {
				cp = new Poly(N);
				mat = new PolyVecL[K];
				for (int i = 0; i < K; i++) {
					mat[i] = new PolyVecL(L, N);
				}
				s1 = new PolyVecL(L, N);
				y = new PolyVecL(L, N);
				z = new PolyVecL(L, N);
				t0 = new PolyVecK(K, N);
				s2 = new PolyVecK(K, N);
				w1 = new PolyVecK(K, N);
				w0 = new PolyVecK(K, N);
				h = new PolyVecK(K, N);

				if (!unpack_sk(t0, s1, s2, sk)) {
					throw new ArgumentException("Private key contains non-canonical eta coefficients.");
				}

				/* Compute rhoprime = CRH(key, rnd, mu) */
				shake256.Init();
				shake256.Absorb(key, SeedBytes);
				shake256.Absorb(rnd, RndBytes);
				shake256.Absorb(mu, CrhBytes);
				shake256.FinalizeAbsorb();
				shake256.Squeeze(rhoprime, 0, CrhBytes);

				/* Expand matrix and transform vectors */
				polyvec_matrix_expand(mat, rho);
				polyvecl_ntt(s1);
				polyveck_ntt(s2);
				polyveck_ntt(t0);

			rej:
				if (!TryNextSigningNonce(ref nonce, out ushort currentNonce)) {
					throw new CryptographicException("ML-DSA signing exhausted its 16-bit nonce space.");
				}
				/* Sample intermediate vector y */
				polyvecl_uniform_gamma1(y, rhoprime, currentNonce);

				/* Matrix-vector multiplication */
				z.CopyFrom(y);
				polyvecl_ntt(z);
				polyvec_matrix_pointwise_montgomery(w1, mat, z);
				polyveck_reduce(w1);
				polyveck_invntt_tomont(w1);

				/* Decompose w and call the random oracle */
				polyveck_caddq(w1);
				polyveck_decompose(w1, w0, w1);
				polyveck_pack_w1(sig, w1);

				shake256.Init();
				shake256.Absorb(mu, CrhBytes);
				shake256.Absorb(sig, K * PolyW1PackedBytes);
				shake256.FinalizeAbsorb();
				shake256.Squeeze(sig, 0, CTildeBytes);
				poly_challenge(cp, sig);
				poly_ntt(cp);

				/* Compute z, reject if it reveals secret */
				polyvecl_pointwise_poly_montgomery(z, cp, s1);
				polyvecl_invntt_tomont(z);
				polyvecl_add(z, z, y);
				polyvecl_reduce(z);
				if (polyvecl_chknorm(z, Gamma1 - Beta) != 0) {
					ClearSigningAttempt(cp, y, z, w1, w0, h);
					goto rej;
				}

				/* Check that subtracting cs2 does not change high bits of w and low bits
				 * do not reveal secret information */
				polyveck_pointwise_poly_montgomery(h, cp, s2);
				polyveck_invntt_tomont(h);
				polyveck_sub(w0, w0, h);
				polyveck_reduce(w0);
				if (polyveck_chknorm(w0, Gamma2 - Beta) != 0) {
					ClearSigningAttempt(cp, y, z, w1, w0, h);
					goto rej;
				}

				/* Compute hints for w1 */
				polyveck_pointwise_poly_montgomery(h, cp, t0);
				polyveck_invntt_tomont(h);
				polyveck_reduce(h);
				if (polyveck_chknorm(h, Gamma2) != 0) {
					ClearSigningAttempt(cp, y, z, w1, w0, h);
					goto rej;
				}

				polyveck_add(w0, w0, h);
				n = polyveck_make_hint(h, w0, w1);
				if (n > Omega) {
					ClearSigningAttempt(cp, y, z, w1, w0, h);
					goto rej;
				}

				/* Write signature */
				pack_sig(sig, sig, z, h);
				return 0;
			} finally {
				CryptographicOperations.ZeroMemory(rhoprime);
				cp?.Clear();
				if (mat != null) {
					foreach (PolyVecL row in mat) {
						row?.Clear();
					}
				}
				s1?.Clear();
				y?.Clear();
				z?.Clear();
				t0?.Clear();
				s2?.Clear();
				w1?.Clear();
				w0?.Clear();
				h?.Clear();
			}
		}

		internal static void ClearSigningAttempt(Poly challenge, PolyVecL y, PolyVecL z,
			PolyVecK w1, PolyVecK w0, PolyVecK h) {
			challenge.Clear();
			y.Clear();
			z.Clear();
			w1.Clear();
			w0.Clear();
			h.Clear();
		}

		internal static bool TryNextSigningNonce(ref int nextNonce, out ushort nonce) {
			if ((uint)nextNonce > ushort.MaxValue) {
				nonce = default;
				return false;
			}

			nonce = (ushort)nextNonce++;
			return true;
		}

		internal bool ExternalMuPreHash(ReadOnlySpan<byte> pk, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, out byte[] mu) {
			if (ctx.Length > 255) {
				mu = null;
				return false;
			}

			Span<byte> header = stackalloc byte[2] { 0, (byte)ctx.Length };
			Span<byte> tr = stackalloc byte[TrBytes];
			using var shake256 = new Shake256();
			shake256.Hash(tr, TrBytes, pk, PublicKeyBytes);
			mu = new byte[CrhBytes];
			ComputeMu(shake256, mu, tr, m, header, ctx);
			return true;
		}

		internal int ml_external_mu_sign(out byte[] sig, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> sk) {
			Span<byte> rnd = stackalloc byte[RndBytes];
			try {
				if (Deterministic) rnd.Clear();
				else RandomNumberGenerator.Fill(rnd);
				return ml_sign_internal(out sig, mu, rnd, sk);
			} finally {
				CryptographicOperations.ZeroMemory(rnd);
			}
		}

		/*************************************************
		* Name:        crypto_sign_signature
		*
		* Description: Computes signature.
		*
		* Arguments:   - uint8_t *sig:   pointer to output signature (of length CRYPTO_BYTES)
		*              - size_t *siglen: pointer to output length of signature
		*              - uint8_t *m:     pointer to message to be signed
		*              - size_t mlen:    length of message
		*              - uint8_t *ctx:   pointer to contex string
		*              - size_t ctxlen:  length of contex string
		*              - uint8_t *sk:    pointer to bit-packed secret key
		*
		* Returns 0 (success) or -1 (context string too long)
		**************************************************/
		internal int ml_sign(out byte[] sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> sk) {
			Span<byte> rnd = stackalloc byte[RndBytes];
			try {
				if (Deterministic) rnd.Clear();
				else RandomNumberGenerator.Fill(rnd);
				return ml_sign(out sig, m, ctx, sk, rnd);
			} finally {
				CryptographicOperations.ZeroMemory(rnd);
			}
		}

		/*************************************************
		* Name:        crypto_sign_signature
		*
		* Description: Computes signature.
		*
		* Arguments:   - uint8_t *sig:   pointer to output signature (of length CRYPTO_BYTES)
		*              - size_t *siglen: pointer to output length of signature
		*              - uint8_t *m:     pointer to message to be signed
		*              - size_t mlen:    length of message
		*              - uint8_t *ctx:   pointer to contex string
		*              - size_t ctxlen:  length of contex string
		*              - uint8_t *sk:    pointer to bit-packed secret key
		*
		* Returns 0 (success) or -1 (context string too long)
		**************************************************/
		internal int ml_sign(out byte[] sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> sk, ReadOnlySpan<byte> rnd) {
			if (ctx.Length > 255) {
				sig = null;
				return -1;
			}
			sig = new byte[SignatureBytes];
			return SignPure(sig, m, ctx, sk, rnd);
		}

		private int SignPure(Span<byte> sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> sk, ReadOnlySpan<byte> rnd) {
			Span<byte> header = stackalloc byte[2] { 0, (byte)ctx.Length };
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				ComputeMu(shake256, mu, sk.Slice(2 * SeedBytes, TrBytes), m, header, ctx);
				return SignMessageDigest(shake256, sig, mu, rnd, sk);
			} finally {
				CryptographicOperations.ZeroMemory(mu);
			}
		}

		/// <summary>
		/// FIPS 204 Algorithm 4 - Generates a pre-hash ML-DSA signature
		/// </summary>
		/// <param name="m">Message</param>
		/// <param name="ctx">Context string</param>
		/// <param name="ph">Pre-hash function</param>
		/// <param name="sk">Private key</param>
		/// <returns>SLH-DSA signature SIG</returns>
		/// <exception cref="ArgumentException"><paramref name="ctx"/> is longer than 255 bytes, or <paramref name="ph"/> is not supported</exception>
		public byte[] hash_ml_sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, PreHashFunction ph) {
			Span<byte> rnd = stackalloc byte[RndBytes];
			try {
				if (Deterministic) rnd.Clear();
				else RandomNumberGenerator.Fill(rnd);
				return hash_ml_sign(sk, m, ctx, ph, rnd);
			} finally {
				CryptographicOperations.ZeroMemory(rnd);
			}
		}

		/// <summary>
		/// FIPS 204 Algorithm 4 - Generates a pre-hash ML-DSA signature - Internal version for ACVP testing with randomness
		/// </summary>
		/// <param name="m">Message</param>
		/// <param name="ctx">Context string</param>
		/// <param name="ph">Pre-hash function</param>
		/// <param name="sk">Private key</param>
		/// <param name="addrnd">Additional randomness, or <c>null</c></param>
		/// <returns>SLH-DSA signature SIG</returns>
		/// <exception cref="ArgumentException"><paramref name="ctx"/> is longer than 255 bytes, or <paramref name="ph"/> is not supported</exception>
		internal byte[] hash_ml_sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, PreHashFunction ph, byte[] addrnd) =>
			hash_ml_sign(sk, m, ctx, ph, addrnd == null ? null_rnd.AsSpan() : addrnd.AsSpan());

		internal byte[] hash_ml_sign(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, PreHashFunction ph, ReadOnlySpan<byte> addrnd) {
			if (ctx.Length > 255) {
				throw new ArgumentException("Context too long");
			}

			Span<byte> ph_m = stackalloc byte[64];
			Span<byte> header = stackalloc byte[2] { 1, (byte)ctx.Length };
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				int length = PreHashUtility.GetPHm(ph, m, ph_m, out var oid);
				ComputeMu(shake256, mu, sk.Slice(2 * SeedBytes, TrBytes), ph_m[..length], header, ctx, oid);
				byte[] sig = new byte[SignatureBytes];
				SignMessageDigest(shake256, sig, mu, addrnd, sk);
				return sig;
			} finally {
				CryptographicOperations.ZeroMemory(mu);
				CryptographicOperations.ZeroMemory(ph_m);
			}
		}

		/*************************************************
		* Name:        crypto_sign
		*
		* Description: Compute signed message.
		*
		* Arguments:   - uint8_t *sm: pointer to output signed message (allocated
		*                             array with CRYPTO_BYTES + mlen bytes),
		*                             can be equal to m
		*              - size_t *smlen: pointer to output length of signed
		*                               message
		*              - const uint8_t *m: pointer to message to be signed
		*              - size_t mlen: length of message
		*              - const uint8_t *ctx: pointer to context string
		*              - size_t ctxlen: length of context string
		*              - const uint8_t *sk: pointer to bit-packed secret key
		*
		* Returns 0 (success) or -1 (context string too long)
		**************************************************/
		internal int ml_sign_message(out byte[] sm, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> sk) {
			if (ctx.Length > 255) {
				sm = null;
				return -1;
			}
			sm = new byte[checked(SignatureBytes + m.Length)];
			Span<byte> rnd = stackalloc byte[RndBytes];
			try {
				if (Deterministic) rnd.Clear();
				else RandomNumberGenerator.Fill(rnd);
				int ret = SignPure(sm.AsSpan(0, SignatureBytes), m, ctx, sk, rnd);
				m.CopyTo(sm.AsSpan(SignatureBytes));
				return ret;
			} finally {
				CryptographicOperations.ZeroMemory(rnd);
			}
		}


		/*************************************************
		* Name:        crypto_sign_verify_internal
		*
		* Description: Verifies signature. Internal API.
		*
		* Arguments:   - uint8_t *m: pointer to input signature
		*              - size_t siglen: length of signature
		*              - const uint8_t *m: pointer to message
		*              - size_t mlen: length of message
		*              - const uint8_t *pre: pointer to prefix string
		*              - size_t prelen: length of prefix string
		*              - const uint8_t *pk: pointer to bit-packed public key
		*
		* Returns 0 if signature could be verified correctly and -1 otherwise
		**************************************************/
		internal int ml_verify_internal(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> pre, ReadOnlySpan<byte> pk) {
			if (sig.Length != SignatureBytes) return -1;
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				ComputePublicMu(shake256, mu, pk, m, pre);
				return VerifyMessageDigest(shake256, sig, mu, pk);
			} finally {
				CryptographicOperations.ZeroMemory(mu);
			}
		}

		private void ComputePublicMu(Shake256 shake256, Span<byte> mu, ReadOnlySpan<byte> pk, ReadOnlySpan<byte> message,
			ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> context = default, ReadOnlySpan<byte> oid = default) {
			shake256.Hash(mu, TrBytes, pk, PublicKeyBytes);
			ComputeMu(shake256, mu, mu[..TrBytes], message, prefix, context, oid);
		}

		internal int ml_verify_internal(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> pk) {
			if (sig.Length != SignatureBytes) return -1;
			using var shake256 = new Shake256();
			return VerifyMessageDigest(shake256, sig, mu, pk);
		}

		private int VerifyMessageDigest(Shake256 shake256, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> mu, ReadOnlySpan<byte> pk) {
			if (sig.Length != SignatureBytes) return -1;
			Span<byte> buf = stackalloc byte[K * PolyW1PackedBytes];
			ReadOnlySpan<byte> rho = pk[..SeedBytes];
			ReadOnlySpan<byte> c = sig[..CTildeBytes];
			Span<byte> c2 = stackalloc byte[CTildeBytes];
			Poly cp;
			PolyVecL[] mat;
			PolyVecL z;
			PolyVecK t1;
			PolyVecK w1;
			PolyVecK h;

			cp = new Poly(N);
			mat = new PolyVecL[K];
			for (int i = 0; i < K; i++) {
				mat[i] = new PolyVecL(L, N);
			}
			z = new PolyVecL(L, N);
			t1 = new PolyVecK(K, N);
			w1 = new PolyVecK(K, N);
			h = new PolyVecK(K, N);

			unpack_pk(t1, pk);
			if (unpack_sig(z, h, sig) != 0) {
				return -1;
			}
			if (polyvecl_chknorm(z, Gamma1 - Beta) != 0) {
				return -1;
			}

			/* Matrix-vector multiplication; compute Az - c2^dt1 */
			poly_challenge(cp, c);
			polyvec_matrix_expand(mat, rho);

			polyvecl_ntt(z);
			polyvec_matrix_pointwise_montgomery(w1, mat, z);

			poly_ntt(cp);
			polyveck_shiftl(t1);
			polyveck_ntt(t1);
			polyveck_pointwise_poly_montgomery(t1, cp, t1);

			polyveck_sub(w1, w1, t1);
			polyveck_reduce(w1);
			polyveck_invntt_tomont(w1);

			/* Reconstruct w1 */
			polyveck_caddq(w1);
			polyveck_use_hint(w1, w1, h);
			polyveck_pack_w1(buf, w1);

			/* Call random oracle and verify challenge */
			shake256.Init();
			shake256.Absorb(mu, CrhBytes);
			shake256.Absorb(buf, K * PolyW1PackedBytes);
			shake256.FinalizeAbsorb();
			shake256.Squeeze(c2, 0, CTildeBytes);
			for (int i = 0; i < CTildeBytes; i++) {
				if (c[i] != c2[i]) {
					return -1;
				}
			}

			return 0;
		}

		/*************************************************
		* Name:        crypto_sign_verify
		*
		* Description: Verifies signature.
		*
		* Arguments:   - uint8_t *m: pointer to input signature
		*              - size_t siglen: length of signature
		*              - const uint8_t *m: pointer to message
		*              - size_t mlen: length of message
		*              - const uint8_t *ctx: pointer to context string
		*              - size_t ctxlen: length of context string
		*              - const uint8_t *pk: pointer to bit-packed public key
		*
		* Returns 0 if signature could be verified correctly and -1 otherwise
		**************************************************/
		internal int ml_verify(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> m, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> pk) {
			if (ctx.Length > 255) {
				return -1;
			}
			if (sig.Length != SignatureBytes) return -1;
			Span<byte> header = stackalloc byte[2] { 0, (byte)ctx.Length };
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				ComputePublicMu(shake256, mu, pk, m, header, ctx);
				return VerifyMessageDigest(shake256, sig, mu, pk);
			} finally {
				CryptographicOperations.ZeroMemory(mu);
			}
		}

		/// <summary>
		/// FIPS 204 Algorithm 8 - Verifies a pre-hash ML-DSA signature
		/// </summary>
		/// <param name="m">Message</param>
		/// <param name="sig">Signature</param>
		/// <param name="ctx">Context string</param>
		/// <param name="ph">Pre-hash function</param>
		/// <param name="pk">Public key</param>
		/// <returns><c>true</c> if the signature is valid, <c>false</c> otherwise</returns>
		/// <exception cref="ArgumentException"><paramref name="ctx"/> is longer than 255 bytes, or <paramref name="ph"/> is not supported</exception>
		internal bool hash_ml_verify(ReadOnlySpan<byte> m, ReadOnlySpan<byte> sig, ReadOnlySpan<byte> ctx, PreHashFunction ph, ReadOnlySpan<byte> pk) {
			if (ctx.Length > 255) {
				throw new ArgumentException("Context too long");
			}

			Span<byte> ph_m = stackalloc byte[64];
			Span<byte> header = stackalloc byte[2] { 1, (byte)ctx.Length };
			Span<byte> mu = stackalloc byte[CrhBytes];
			using var shake256 = new Shake256();
			try {
				int length = PreHashUtility.GetPHm(ph, m, ph_m, out var oid);
				ComputePublicMu(shake256, mu, pk, ph_m[..length], header, ctx, oid);
				return VerifyMessageDigest(shake256, sig, mu, pk) == 0;
			} finally {
				CryptographicOperations.ZeroMemory(mu);
				CryptographicOperations.ZeroMemory(ph_m);
			}
		}

		/*************************************************
		* Name:        crypto_sign_open
		*
		* Description: Verify signed message.
		*
		* Arguments:   - uint8_t *m: pointer to output message (allocated
		*                            array with smlen bytes), can be equal to sm
		*              - size_t *mlen: pointer to output length of message
		*              - const uint8_t *sm: pointer to signed message
		*              - size_t smlen: length of signed message
		*              - const uint8_t *ctx: pointer to context tring
		*              - size_t ctxlen: length of context string
		*              - const uint8_t *pk: pointer to bit-packed public key
		*
		* Returns 0 if signed message could be verified correctly and -1 otherwise
		**************************************************/
		internal int ml_verify_message(out byte[] m, ReadOnlySpan<byte> sm, ReadOnlySpan<byte> ctx, ReadOnlySpan<byte> pk) {
			if (sm.Length < SignatureBytes || ml_verify(sm[..SignatureBytes], sm[SignatureBytes..], ctx, pk) != 0) {
				m = null;
				return -1;
			}
			m = sm[SignatureBytes..].ToArray();
			return 0;
		}
	}
}