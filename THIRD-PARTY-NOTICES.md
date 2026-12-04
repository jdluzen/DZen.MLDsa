# Third-party notices

## Project license

Unless otherwise noted, original DZen.MLDsa contributions are copyright Joe Dluzen and licensed under the MIT License in the repository-root `LICENSE` file. Third-party components and test data retain their own notices and terms as described below.

## PQnet

The scalar ML-DSA implementation in `src/DZen.MLDsa/Upstream` is adapted from [PQnet](https://github.com/pdb0102/PQnet), copyright Peter Dennis Bartok. The original MIT license is included at `src/DZen.MLDsa/Upstream/LICENSE`.

## SHA3

The runtime dependency [SHA3](https://github.com/jdluzen/sha3) version 1.1.0 is distributed under the Apache License 2.0, as declared in its NuGet package metadata. The package provides the managed SHAKE128 and SHAKE256 APIs used by this library. Its license and package details are available from the [SHA3 NuGet package](https://www.nuget.org/packages/SHA3/1.1.0).

## NIST ACVP vectors

ACVP test vector JSON files in `tests/DZen.MLDsa.Tests/Vectors` were sourced from the [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, plus the initial ML-DSA ACVP vectors distributed with PQnet. The vectors are public test data; see the upstream repositories for their terms and metadata.

## CIRCL vectors and Go reference

The ACVP vector subset in `tests/DZen.MLDsa.Tests/Vectors/circl` and the Go interoperability harness use [Cloudflare CIRCL](https://github.com/cloudflare/circl) v1.6.5. CIRCL's BSD-style license is retained beside the vectors at `tests/DZen.MLDsa.Tests/Vectors/circl/LICENSE`.

## Wycheproof vectors

The ML-DSA vectors in `tests/DZen.MLDsa.Tests/Vectors/wycheproof` are from [C2SP Wycheproof](https://github.com/C2SP/wycheproof) commit `c0cfeee0654850a5f407628a00381e6e685227cd`. The Apache License 2.0 is included in that directory.

## C2SP/CCTV vectors

The 100-, 10,000-, and 60,000,000-iteration ML-DSA accumulated digests, and exhaustive field-operation digest, are specified in [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/b88c4b206254ac543df240097e0f1fcc6a664821/ML-DSA) at commit `b88c4b206254ac543df240097e0f1fcc6a664821`. The local corpus is test data, not a software dependency; consult the upstream repository for its licensing and terms.

## RFC examples

The PEM examples in `tests/DZen.MLDsa.Tests/Vectors/rfc9881` are from [RFC 9881, Appendix C](https://www.rfc-editor.org/rfc/rfc9881.html#appendix-C), published by the RFC Editor.

## Interoperability dependencies

- Java interop: [Bouncy Castle](https://www.bouncycastle.org/) `bcprov-jdk18on` 1.80; MIT license.
- Rust interop: [RustCrypto `ml-dsa`](https://github.com/RustCrypto/signatures/tree/master/ml-dsa) 0.1.2; Apache-2.0 OR MIT. Additional Rust dependencies are recorded in `tests/interop-rust/Cargo.lock`.
- C interop: OpenSSL 3.5 or later's FIPS 204 ML-DSA EVP implementation; Apache License 2.0. The optional CLI and C harnesses are development/test tooling only.
- Benchmarks: [BenchmarkDotNet](https://github.com/dotnet/BenchmarkDotNet) 0.15.8; MIT license. This is a development-only dependency and is not referenced by the library.
