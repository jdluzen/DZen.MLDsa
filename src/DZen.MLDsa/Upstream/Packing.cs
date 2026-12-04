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

namespace PQnet {
	internal abstract partial class MlDsaBase {

		/*************************************************
		* Name:        pack_pk
		*
		* Description: Bit-pack public key pk = (rho, t1).
		*
		* Arguments:   - uint8_t pk[]: output byte array
		*              - const uint8_t rho[]: byte array containing rho
		*              - const polyveck *t1: pointer to vector t1
		**************************************************/
		private void pack_pk(Span<byte> pk, ReadOnlySpan<byte> rho, PolyVecK t1) {
			for (int i = 0; i < SeedBytes; i++) {
				pk[i] = rho[i];
			}

			for (int i = 0; i < K; i++) {
				polyt1_pack(pk, SeedBytes + (i * PolyT1PackedBytes), t1.vec[i]);
			}
		}

		/*************************************************
		* Name:        unpack_pk
		*
		* Description: Unpack polynomial vector t1 from public key pk = (rho, t1).
		*
		* Arguments:   - const polyveck *t1: pointer to output vector t1
		*              - uint8_t pk[]: byte array containing bit-packed pk
		**************************************************/
		void unpack_pk(PolyVecK t1, ReadOnlySpan<byte> pk) {
			for (int i = 0; i < K; i++) {
				polyt1_unpack(t1.vec[i], pk, SeedBytes + (i * PolyT1PackedBytes));
			}
		}

		/*************************************************
		* Name:        pack_sk
		*
		* Description: Bit-pack secret key sk = (rho, key, tr, s1, s2, t0).
		*
		* Arguments:   - uint8_t sk[]: output byte array
		*              - const uint8_t rho[]: byte array containing rho
		*              - const uint8_t tr[]: byte array containing tr
		*              - const uint8_t key[]: byte array containing key
		*              - const polyveck *t0: pointer to vector t0
		*              - const polyvecl *s1: pointer to vector s1
		*              - const polyveck *s2: pointer to vector s2
		**************************************************/
		private void pack_sk(Span<byte> sk, ReadOnlySpan<byte> rho, ReadOnlySpan<byte> tr, ReadOnlySpan<byte> key, PolyVecK t0, PolyVecL s1, PolyVecK s2) {
			int sk_offset;
			int i;

			sk_offset = 0;

			for (i = 0; i < SeedBytes; i++) {
				sk[sk_offset + i] = rho[i];
			}
			sk_offset += SeedBytes;

			for (i = 0; i < SeedBytes; i++) {
				sk[sk_offset + i] = key[i];
			}
			sk_offset += SeedBytes;

			for (i = 0; i < TrBytes; i++) {
				sk[sk_offset + i] = tr[i];
			}
			sk_offset += TrBytes;

			for (i = 0; i < L; i++) {
				polyeta_pack(sk, sk_offset + (i * PolyEtaPackedBytes), s1.vec[i]);
			}
			sk_offset += L * PolyEtaPackedBytes;

			for (i = 0; i < K; i++) {
				polyeta_pack(sk, sk_offset + (i * PolyEtaPackedBytes), s2.vec[i]);
			}
			sk_offset += K * PolyEtaPackedBytes;

			for (i = 0; i < K; i++) {
				polyt0_pack(sk, sk_offset + (i * PolyT0PackedBytes), t0.vec[i]);
			}
		}

		/*************************************************
		* Name:        unpack_sk
		*
		* Description: Unpack polynomial vectors from secret key sk.
		*
		* Arguments:   - const polyveck *t0: pointer to output vector t0
		*              - const polyvecl *s1: pointer to output vector s1
		*              - const polyveck *s2: pointer to output vector s2
		*              - uint8_t sk[]: byte array containing bit-packed sk
		**************************************************/
		private bool unpack_sk(PolyVecK t0, PolyVecL s1, PolyVecK s2, ReadOnlySpan<byte> sk) {
			int invalidEtaEncoding = 0;
			int sk_offset = (2 * SeedBytes) + TrBytes;

			for (int i = 0; i < L; i++) {
				polyeta_unpack(s1.vec[i], sk, sk_offset + (i * PolyEtaPackedBytes), ref invalidEtaEncoding);
			}
			sk_offset += L * PolyEtaPackedBytes;

			for (int i = 0; i < K; i++) {
				polyeta_unpack(s2.vec[i], sk, sk_offset + (i * PolyEtaPackedBytes), ref invalidEtaEncoding);
			}
			sk_offset += K * PolyEtaPackedBytes;

			for (int i = 0; i < K; i++) {
				polyt0_unpack(t0.vec[i], sk, sk_offset + (i * PolyT0PackedBytes));
			}

			return invalidEtaEncoding == 0;
		}

		/*************************************************
		* Name:        pack_sig
		*
		* Description: Bit-pack signature sig = (c, z, h).
		*
		* Arguments:   - uint8_t sig[]: output byte array
		*              - const uint8_t *c: pointer to challenge hash length SeedBytes
		*              - const polyvecl *z: pointer to vector z
		*              - const polyveck *h: pointer to hint vector h
		**************************************************/
		private void pack_sig(Span<byte> sig, ReadOnlySpan<byte> c, PolyVecL z, PolyVecK h) {
			int sig_offset;
			int k;

			sig_offset = 0;

			for (int i = 0; i < CTildeBytes; i++) {
				sig[sig_offset + i] = c[i];
			}
			sig_offset += CTildeBytes;

			for (int i = 0; i < L; i++) {
				polyz_pack(sig, sig_offset + (i * PolyZPackedBytes), z.vec[i]);
			}
			sig_offset += L * PolyZPackedBytes;

			/* Encode h */
			for (int i = 0; i < Omega + K; i++) {
				sig[sig_offset + i] = 0;
			}

			k = 0;
			for (int i = 0; i < K; i++) {
				for (int j = 0; j < N; j++) {
					if (h.vec[i].coeffs[j] != 0) {
						sig[sig_offset + k++] = (byte)j;
					}
				}

				sig[sig_offset + Omega + i] = (byte)k;
			}
		}

		/*************************************************
		* Name:        unpack_sig
		*
		* Description: Unpack polynomial vectors from signature sig = (c, z, h).
		*
		* Arguments:   - polyvecl *z: pointer to output vector z
		*              - polyveck *h: pointer to output hint vector h
		*              - const uint8_t sig[]: byte array containing
		*                bit-packed signature
		*
		* Returns 1 in case of malformed signature; otherwise 0.
		**************************************************/
		private int unpack_sig(PolyVecL z, PolyVecK h, ReadOnlySpan<byte> sig) {
			int sig_offset;
			int k;

			sig_offset = CTildeBytes;

			for (int i = 0; i < L; i++) {
				polyz_unpack(z.vec[i], sig, sig_offset + (i * PolyZPackedBytes));
			}
			sig_offset += L * PolyZPackedBytes;

			/* Decode h */
			k = 0;
			for (int i = 0; i < K; i++) {
				for (int j = 0; j < N; ++j) {
					h.vec[i].coeffs[j] = 0;
				}

				if (sig[sig_offset + Omega + i] < k || sig[sig_offset + Omega + i] > Omega) {
					return 1;
				}

				for (int j = k; j < sig[sig_offset + Omega + i]; ++j) {
					/* Coefficients are ordered for strong unforgeability */
					if (j > k && sig[sig_offset + j] <= sig[sig_offset + j - 1]) {
						return 1;
					}
					h.vec[i].coeffs[sig[sig_offset + j]] = 1;
				}

				k = sig[sig_offset + Omega + i];
			}

			/* Extra indices are zero for strong unforgeability */
			for (int j = k; j < Omega; ++j) {
				if (sig[sig_offset + j] != 0) {
					return 1;
				}
			}

			return 0;
		}
	}
}