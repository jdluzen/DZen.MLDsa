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

using System;
using System.Buffers;

using DZen.Security.Cryptography;
using CryptographicOperations = System.Security.Cryptography.CryptographicOperations;

namespace PQnet {
	internal class PreHashUtility {
		/// <summary>
		/// Calculate PHm and oid for pre-hash functions
		/// </summary>
		/// <param name="ph"></param>
		/// <param name="m"></param>
		/// <param name="oid"></param>
		/// <param name="destination"></param>
		/// <returns>Number of digest bytes written to the destination.</returns>
		/// <exception cref="ArgumentOutOfRangeException"></exception>
		/// <exception cref="ArgumentException"></exception>
		internal static int GetPHm(PreHashFunction ph, ReadOnlySpan<byte> m, Span<byte> destination, out ReadOnlySpan<byte> oid) {
			oid = GetOid(ph);
			int length = ph switch {
				PreHashFunction.SHA224 or PreHashFunction.SHA512_224 or PreHashFunction.SHA3_224 => 28,
				PreHashFunction.SHA256 or PreHashFunction.SHA512_256 or PreHashFunction.SHA3_256 or PreHashFunction.SHAKE128 => 32,
				PreHashFunction.SHA384 or PreHashFunction.SHA3_384 => 48,
				PreHashFunction.SHA512 or PreHashFunction.SHA3_512 or PreHashFunction.SHAKE256 => 64,
				_ => throw new ArgumentOutOfRangeException(nameof(ph))
			};
			if (destination.Length < length) {
				throw new ArgumentException($"Destination must hold {length} bytes.", nameof(destination));
			}
			destination = destination[..length];
			switch (ph) {
				case PreHashFunction.SHA224:
					DZen.MLDsa.Sha2Truncated.Hash224(m, destination);
					break;

				case PreHashFunction.SHA256:
					System.Security.Cryptography.SHA256.HashData(m, destination);
					break;

				case PreHashFunction.SHA384:
					System.Security.Cryptography.SHA384.HashData(m, destination);
					break;

				case PreHashFunction.SHA512:
					System.Security.Cryptography.SHA512.HashData(m, destination);
					break;

				case PreHashFunction.SHA512_224:
					DZen.MLDsa.Sha2Truncated.Hash512_224(m, destination);
					break;

				case PreHashFunction.SHA512_256:
					DZen.MLDsa.Sha2Truncated.Hash512_256(m, destination);
					break;

				case PreHashFunction.SHA3_224:
					using (var sha3 = new SHA3224Managed()) Hash(sha3, m, destination);
					break;

				case PreHashFunction.SHA3_256:
					using (var sha3 = new SHA3256Managed()) Hash(sha3, m, destination);
					break;

				case PreHashFunction.SHA3_384:
					using (var sha3 = new SHA3384Managed()) Hash(sha3, m, destination);
					break;

				case PreHashFunction.SHA3_512:
					using (var sha3 = new SHA3512Managed()) Hash(sha3, m, destination);
					break;

				case PreHashFunction.SHAKE128:
					Shake128.HashData(m, destination);
					break;

				case PreHashFunction.SHAKE256:
					Shake256.HashData(m, destination);
					break;

				default:
					throw new ArgumentException($"Invalid hash function '{ph}'");
			}
			return length;
		}

		private static ReadOnlySpan<byte> GetOid(PreHashFunction ph) => ph switch {
			PreHashFunction.SHA224 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04],
			PreHashFunction.SHA256 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
			PreHashFunction.SHA384 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
			PreHashFunction.SHA512 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
			PreHashFunction.SHA512_224 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05],
			PreHashFunction.SHA512_256 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06],
			PreHashFunction.SHA3_224 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07],
			PreHashFunction.SHA3_256 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08],
			PreHashFunction.SHA3_384 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09],
			PreHashFunction.SHA3_512 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A],
			PreHashFunction.SHAKE128 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0B],
			PreHashFunction.SHAKE256 => [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0C],
			_ => throw new ArgumentOutOfRangeException(nameof(ph))
		};

		private static void Hash(System.Security.Cryptography.HashAlgorithm hash, ReadOnlySpan<byte> message, Span<byte> destination) {
			// The current SHA3 dependency supports TransformBlock, but not TryComputeHash.
			if (!message.IsEmpty) {
				byte[] block = ArrayPool<byte>.Shared.Rent(1024);
				try {
					while (!message.IsEmpty) {
						int length = Math.Min(message.Length, 1024);
						message[..length].CopyTo(block);
						hash.TransformBlock(block, 0, length, null, 0);
						message = message[length..];
					}
				} finally {
					CryptographicOperations.ZeroMemory(block);
					ArrayPool<byte>.Shared.Return(block);
				}
			}
			hash.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
			byte[] digest = hash.Hash;
			try {
				if (digest.Length != destination.Length) {
					throw new System.Security.Cryptography.CryptographicException("Unexpected prehash length.");
				}
				digest.AsSpan().CopyTo(destination);
			} finally {
				CryptographicOperations.ZeroMemory(digest);
			}
		}
	}
}
