> **Warranty Disclaimer:** This software is provided **"AS IS"**, without warranty
> of any kind, express or implied, including but not limited to merchantability,
> fitness for a particular purpose, and non-infringement. It has **not** undergone
> an independent security audit, may contain bugs, and is published with no support
> guarantee or SLA. See [LICENSE](LICENSE) (Apache License 2.0).

# ap2p-kt

Kotlin (JVM) SDK for the white-label AP2P E2E v1 protocol,
backed by `ap2p-ffi` (UniFFI bindings over `ap2p-core`), coroutines, and OkHttp.

## Highlights

- **White-label only:** callers must supply an explicit `namespace`.
- **Hybrid post-quantum E2E:** `X25519 + ML-KEM-1024`, `Ed25519 + ML-DSA-65`, 60-digit safety numbers, `HybridIdentity.fromKeySeeds` raw seed import, verified peer public keys (`peerPublicKeys` / `peerIdentity`), pairwise unicast (`sendJsonTo` / `sendBinaryTo` / `sendBlob`), `Room` with auto-reconnect, `wake()`, `RelayError`, `ConnectionStatusChanged`, and `PeerTransportChanged`, `Session`, and `MailboxClient` with persistent cursors, `(bucket, seq)` envelopes, paged `replay()`, shared coalescing token providers (`OpenMintMailboxTokenProvider`, `CustomMailboxTokenProvider`), `originHeader`, and adaptive slow-link replay.
- **TURN credentials helper:** `TurnCredentialsProvider` fetches and caches time-limited `turn:`/`turns:` ICE servers with redacted `toString()`.
- **Private by default:** `IpPrivacyMode.TRUSTED_DIRECT` with default-deny `allowsDirect`, plus `TURN_ONLY` and `WS_ONLY`.
- **Sealed anti-rollback custody:** `JvmKeyStoreCustody` (file-based `0600` software `PKCS12` keystore — **not** hardware-backed Android Keystore) and `KeyfileCustody` (`0700` directory, `0600` POSIX permissions, `fsync`, atomic move, SHA-256 filenames, coroutine `Mutex`, slot binding).
- **Proxy support for `ws_only`:** explicit SOCKS5 (RFC 1928 + RFC 1929 auth, IPv4/IPv6/domain `ATYP` with no reverse-DNS leaks) and HTTP `CONNECT` (with Basic auth) via `ProxyConfig`.
- **Redacted formatting:** every secret, event, and engine class returns `"<redacted>"` from `toString()` and implements `Closeable`.
- **Multi-home striping & failover:** configure `RoomEndpoint`, `MailboxEndpoint`, or `PinEndpoint` lists plus `encodeMultiInviteFragment` / `parseMultiInviteFragment` across independent operators.
- **Encrypted blobs & CAR/CID pinning:** `PinClient` (`putBlob`, `putBlobChunked`, `getBlob`, `getBlobChunked`) with adaptive CARv1 (`<= 64 MiB`) and resumable block-by-block fallback (`<= 256 MiB`), plus DataChannel `BlobSender` / `BlobReceiver`.
- **Opt-in cover traffic:** `CoverTrafficConfig` (`CoverSchedule`) emits padded AEAD-encrypted chaff frames driven by room ticks.
- **Multi-device delegation & revocation:** `PeerDelegationInfo` and `RevocationStore` supporting root-signed device delegation certificates and revocation tombstones.
- **Post-quantum E2E media (`SFrame`):** RFC 9605 `AES_256_GCM_SHA512_128` frame encryption hooks via `MediaEpochKey`, `SFrameSender`, and `SFrameReceiver`.

## Notice

This package includes unmodified Mozilla UniFFI generated binding scaffolding (MPL-2.0) wrapping the Apache-2.0 `ap2p-core` Rust library.

## Build & Test

Build the local native library and run tests:

```sh
./scripts/build-native.sh && ./gradlew test
```
