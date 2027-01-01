package ap2p

import com.google.gson.Gson
import com.google.gson.JsonObject
import uniffi.ap2p_ffi.*
import java.io.Closeable
import java.util.Base64

open class Ap2pException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

class PeerNotFoundException(val peerId: String, cause: Throwable? = null) :
    Ap2pException("peer not found: $peerId", cause)

internal inline fun <T> wrapFfi(block: () -> T): T {
    Ap2pNative.ensureLoaded()
    return try {
        block()
    } catch (e: FfiException.PeerNotFound) {
        throw PeerNotFoundException(e.peerId, e)
    } catch (e: FfiException) {
        throw Ap2pException(e.message ?: e.toString(), e)
    }
}

internal val ap2pGson = Gson()

const val CAP_ROOM: UInt = 0x01u
const val CAP_SESSION: UInt = 0x02u
const val CAP_MAILBOX: UInt = 0x04u
const val CAP_ALL: UInt = 0x07u

data class Fingerprint(val hex: String, val emoji: String)

data class PeerPublicKeys(
    val ed25519: ByteArray,
    val mldsa65: ByteArray,
    val ed25519B64Url: String,
    val mldsa65B64Url: String,
    val rootEd25519: ByteArray? = null,
    val rootMldsa65: ByteArray? = null,
    val rootEd25519B64Url: String? = null,
    val rootMldsa65B64Url: String? = null,
) {
    val effectiveEd25519: ByteArray get() = rootEd25519 ?: ed25519
    val effectiveMldsa65: ByteArray get() = rootMldsa65 ?: mldsa65

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PeerPublicKeys) return false
        return ed25519.contentEquals(other.ed25519) &&
            mldsa65.contentEquals(other.mldsa65) &&
            ed25519B64Url == other.ed25519B64Url &&
            mldsa65B64Url == other.mldsa65B64Url &&
            ((rootEd25519 == null && other.rootEd25519 == null) || (rootEd25519 != null && other.rootEd25519 != null && rootEd25519.contentEquals(other.rootEd25519))) &&
            ((rootMldsa65 == null && other.rootMldsa65 == null) || (rootMldsa65 != null && other.rootMldsa65 != null && rootMldsa65.contentEquals(other.rootMldsa65))) &&
            rootEd25519B64Url == other.rootEd25519B64Url &&
            rootMldsa65B64Url == other.rootMldsa65B64Url
    }

    override fun hashCode(): Int {
        var r = ed25519.contentHashCode()
        r = 31 * r + mldsa65.contentHashCode()
        r = 31 * r + ed25519B64Url.hashCode()
        r = 31 * r + mldsa65B64Url.hashCode()
        r = 31 * r + (rootEd25519?.contentHashCode() ?: 0)
        r = 31 * r + (rootMldsa65?.contentHashCode() ?: 0)
        r = 31 * r + (rootEd25519B64Url?.hashCode() ?: 0)
        r = 31 * r + (rootMldsa65B64Url?.hashCode() ?: 0)
        return r
    }

    companion object {
        internal fun fromJson(raw: String): PeerPublicKeys {
            val dec = Base64.getUrlDecoder()
            val obj = ap2pGson.fromJson(raw, JsonObject::class.java)
            val edB64 = obj.get("ed_pub").asString
            val mlB64 = obj.get("mldsa_pub").asString
            val rEdB64 = obj.get("root_ed_pub")?.takeIf { !it.isJsonNull }?.asString
            val rMlB64 = obj.get("root_mldsa_pub")?.takeIf { !it.isJsonNull }?.asString
            return PeerPublicKeys(
                ed25519 = dec.decode(edB64),
                mldsa65 = dec.decode(mlB64),
                ed25519B64Url = edB64,
                mldsa65B64Url = mlB64,
                rootEd25519 = rEdB64?.let { dec.decode(it) },
                rootMldsa65 = rMlB64?.let { dec.decode(it) },
                rootEd25519B64Url = rEdB64,
                rootMldsa65B64Url = rMlB64,
            )
        }
    }
}

data class PeerIdentityInfo(
    val fingerprint: Fingerprint,
    val publicKeys: PeerPublicKeys,
    val delegation: PeerDelegationInfo? = null,
)

enum class PeerTransport(val wire: String) {
    SIGNALING("signaling"),
    RELAYED_RTC("relayed_rtc"),
    DIRECT_RTC("direct_rtc");

    companion object {
        internal fun fromWire(s: String?): PeerTransport? = entries.firstOrNull { it.wire == s }
    }
}

data class RoomConnectionStatus(
    val state: String, // "connecting" | "joined" | "reconnecting" | "closed"
    val activeEndpoints: Int = 0,
    val totalEndpoints: Int = 0,
    val attempt: Int = 0,
    val reason: String? = null,
)

data class PeerDelegationInfo(
    val root: Fingerprint,
    val device: Fingerprint,
    val deviceLabel: String,
    val serial: ULong,
    val issuedAt: ULong,
    val expiresAt: ULong,
    val capabilities: UInt,
) {
    companion object {
        internal fun fromJson(obj: JsonObject): PeerDelegationInfo {
            val r = obj.getAsJsonObject("root")
            val d = obj.getAsJsonObject("device")
            return PeerDelegationInfo(
                root = Fingerprint(r.get("hex").asString, r.get("emoji").asString),
                device = Fingerprint(d.get("hex").asString, d.get("emoji").asString),
                deviceLabel = obj.get("device_label").asString,
                serial = obj.get("serial").asLong.toULong(),
                issuedAt = obj.get("issued_at").asLong.toULong(),
                expiresAt = obj.get("expires_at").asLong.toULong(),
                capabilities = obj.get("capabilities").asLong.toUInt(),
            )
        }
    }
}

enum class IpPrivacyMode(val wire: String) {
    WS_ONLY("ws_only"),
    TURN_ONLY("turn_only"),
    TRUSTED_DIRECT("trusted_direct"),
    DIRECT("direct"),
}

data class MailboxRotation(val mode: String = "daily_utc", val lookbackDays: UInt = 7u)

data class SealedExport(val blob: ByteArray, val generation: ULong, val saveToken: ByteArray) {
    override fun toString(): String = "<redacted>"
}

sealed class SessionOpenOutcome {
    data class Opened(val plaintext: ByteArray) : SessionOpenOutcome() {
        override fun toString(): String = "Opened(<redacted>)"
    }
    data object Again : SessionOpenOutcome()
    data object Drop : SessionOpenOutcome()
}

class NamespaceConfig(
    namespace: String,
    channelLabel: String? = null,
    storagePrefix: String? = null,
) : Closeable {
    internal val raw: FfiNamespaceConfig = wrapFfi {
        FfiNamespaceConfig(namespace, channelLabel, storagePrefix)
    }

    fun namespace(): String = wrapFfi { raw.namespace() }
    fun channelLabel(): String = wrapFfi { raw.channelLabel() }
    fun storagePrefix(): String = wrapFfi { raw.storagePrefix() }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class RoomSecret internal constructor(internal val raw: FfiRoomSecret) : Closeable {
    companion object {
        fun generate(): RoomSecret = RoomSecret(wrapFfi { FfiRoomSecret.generate() })
        fun fromBytes(bytes: ByteArray): RoomSecret = RoomSecret(wrapFfi { FfiRoomSecret.fromBytes(bytes) })
        fun fromBase64Url(s: String): RoomSecret = RoomSecret(wrapFfi { FfiRoomSecret.fromB64url(s) })
    }

    fun toBase64Url(): String = wrapFfi { raw.toB64url() }
    fun asBytes(): ByteArray = wrapFfi { raw.asBytes() }
    val isDisposed: Boolean get() = raw.isDisposed()

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class HybridIdentity internal constructor(internal val raw: FfiHybridIdentity) : Closeable {
    companion object {
        fun generate(cfg: NamespaceConfig): HybridIdentity =
            HybridIdentity(wrapFfi { FfiHybridIdentity.generate(cfg.raw) })

        fun fromSeed(seed: ByteArray, cfg: NamespaceConfig): HybridIdentity =
            HybridIdentity(wrapFfi { FfiHybridIdentity.fromSeed(seed, cfg.raw) })

        fun fromSeedBase64Url(seedB64url: String, cfg: NamespaceConfig): HybridIdentity =
            HybridIdentity(wrapFfi { FfiHybridIdentity.fromSeedB64url(seedB64url, cfg.raw) })

        fun fromKeySeeds(edSeed: ByteArray, mldsaSeed: ByteArray): HybridIdentity =
            HybridIdentity(wrapFfi { FfiHybridIdentity.fromKeySeeds(edSeed, mldsaSeed) })

        fun fromKeySeedsBase64Url(edSeedB64url: String, mldsaSeedB64url: String): HybridIdentity =
            HybridIdentity(wrapFfi { FfiHybridIdentity.fromKeySeedsB64url(edSeedB64url, mldsaSeedB64url) })
    }

    fun edPub(): ByteArray = wrapFfi { raw.edPub() }
    fun mldsaPub(): ByteArray = wrapFfi { raw.mldsaPub() }

    fun fingerprint(): Fingerprint {
        val obj = ap2pGson.fromJson(wrapFfi { raw.fingerprintJson() }, JsonObject::class.java)
        return Fingerprint(obj.get("hex").asString, obj.get("emoji").asString)
    }

    fun assertForRoom(cfg: NamespaceConfig, roomId: String, peerId: String, rkB64url: String = ""): String =
        wrapFfi { raw.assertForRoom(cfg.raw, roomId, peerId, rkB64url) }

    fun withDelegationJson(cfg: NamespaceConfig, certJson: String): HybridIdentity =
        HybridIdentity(wrapFfi { raw.withDelegationJson(cfg.raw, certJson) })

    fun delegationJson(): String? = wrapFfi { raw.delegationJson() }

    fun effectiveFingerprint(): Fingerprint {
        val obj = ap2pGson.fromJson(wrapFfi { raw.effectiveFingerprintJson() }, JsonObject::class.java)
        return Fingerprint(obj.get("hex").asString, obj.get("emoji").asString)
    }

    fun createDeviceLinkRequestJson(cfg: NamespaceConfig, deviceLabel: String): String =
        wrapFfi { raw.createDeviceLinkRequestJson(cfg.raw, deviceLabel) }

    fun issueDelegationCertJson(
        cfg: NamespaceConfig,
        reqJson: String,
        serial: ULong,
        issuedAt: ULong,
        expiresAt: ULong,
        capabilities: UInt = CAP_ALL,
    ): String = wrapFfi {
        raw.issueDelegationCertJson(cfg.raw, reqJson, serial, issuedAt, expiresAt, capabilities)
    }

    fun issueRevocationTombstoneJson(
        cfg: NamespaceConfig,
        revSeq: ULong,
        issuedAt: ULong,
        revokedDeviceHex: String? = null,
        revokedSerial: ULong? = null,
        minValidSerial: ULong = 1u,
    ): String = wrapFfi {
        raw.issueRevocationTombstoneJson(
            cfg.raw,
            revSeq,
            issuedAt,
            revokedDeviceHex,
            revokedSerial,
            minValidSerial,
        )
    }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class PrivateBundle internal constructor(internal val raw: FfiPrivateBundle) : Closeable {
    companion object {
        fun generate(): PrivateBundle {
            Ap2pNative.ensureLoaded()
            return PrivateBundle(FfiPrivateBundle.generate())
        }

        fun fromSeeds(kx: ByteArray, xw: ByteArray, mk: ByteArray): PrivateBundle =
            PrivateBundle(wrapFfi { FfiPrivateBundle.fromSeeds(kx, xw, mk) })
    }

    fun publicBundleJson(bundleIdJson: String? = null): String =
        wrapFfi { raw.publicBundleJson(bundleIdJson) }

    fun publicBundleBase64Url(bundleIdJson: String? = null): String =
        wrapFfi { raw.publicBundleB64url(bundleIdJson) }

    fun signWithIdentity(identity: HybridIdentity, cfg: NamespaceConfig): String =
        wrapFfi { raw.signWithIdentity(identity.raw, cfg.raw) }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class SealedStateGuard internal constructor(internal val raw: FfiSealedStateGuard) : Closeable {
    constructor() : this(newRaw())

    companion object {
        private fun newRaw(): FfiSealedStateGuard {
            Ap2pNative.ensureLoaded()
            return FfiSealedStateGuard()
        }

        fun forSlot(slot: String): SealedStateGuard =
            SealedStateGuard(wrapFfi { FfiSealedStateGuard.forSlot(slot) })

        fun withExpected(generation: ULong, saveToken: ByteArray): SealedStateGuard =
            SealedStateGuard(wrapFfi { FfiSealedStateGuard.withExpected(generation, saveToken) })
    }

    fun setSlot(slot: String) = wrapFfi { raw.setSlot(slot) }
    fun slot(): String? = wrapFfi { raw.slot() }
    fun lastGeneration(): ULong? = wrapFfi { raw.lastGeneration() }
    fun lastSaveToken(): ByteArray? = wrapFfi { raw.lastSaveToken() }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class RevocationStore internal constructor(internal val raw: FfiRevocationStore) : Closeable {
    constructor() : this(newRaw())

    companion object {
        private fun newRaw(): FfiRevocationStore {
            Ap2pNative.ensureLoaded()
            return FfiRevocationStore()
        }

        fun fromJson(cfg: NamespaceConfig, storeJson: String): RevocationStore =
            RevocationStore(wrapFfi { FfiRevocationStore.fromJson(cfg.raw, storeJson) })
    }

    fun toJson(): String = wrapFfi { raw.toJson() }
    fun pinRoot(rootFpHex: String) = wrapFfi { raw.pinRoot(rootFpHex) }
    fun unpinRoot(rootFpHex: String) = wrapFfi { raw.unpinRoot(rootFpHex) }
    fun isPinned(rootFpHex: String): Boolean = wrapFfi { raw.isPinned(rootFpHex) }
    fun ingestJson(cfg: NamespaceConfig, tombstoneJson: String): Boolean =
        wrapFfi { raw.ingestJson(cfg.raw, tombstoneJson) }
    fun ingestTrackedJson(cfg: NamespaceConfig, tombstoneJson: String): Boolean =
        wrapFfi { raw.ingestTrackedJson(cfg.raw, tombstoneJson) }
    fun observeRoot(rootFpHex: String) = wrapFfi { raw.observeRoot(rootFpHex) }
    fun isCertRevokedJson(cfg: NamespaceConfig, certJson: String): Boolean =
        wrapFfi { raw.isCertRevokedJson(cfg.raw, certJson) }
    fun generation(): ULong = wrapFfi { raw.generation() }
    fun minValidSerial(rootFpHex: String): ULong = wrapFfi { raw.minValidSerial(rootFpHex) }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

class Session internal constructor(
    internal val raw: FfiSession,
    private val boundRevocations: RevocationStore? = null,
) : Closeable {
    companion object {
        fun begin(
            cfg: NamespaceConfig,
            me: PrivateBundle,
            theirBundleJson: String,
            context: String,
            myIdJson: String? = null,
            nowUnixS: ULong? = null,
            revocations: RevocationStore? = null,
        ): Session {
            val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
            return Session(wrapFfi {
                FfiSession.beginAt(cfg.raw, me.raw, myIdJson, theirBundleJson, context, effNow, revocations?.raw)
            }, revocations)
        }

        fun accept(
            cfg: NamespaceConfig,
            me: PrivateBundle,
            envelope: ByteArray,
            context: String,
            myIdJson: String? = null,
            nowUnixS: ULong? = null,
            revocations: RevocationStore? = null,
        ): Pair<Session, ByteArray>? {
            val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
            val res = wrapFfi {
                ffiSessionAcceptAt(cfg.raw, me.raw, myIdJson, envelope, context, effNow, revocations?.raw)
            } ?: return null
            return try {
                val sess = wrapFfi { res.session() }
                val pt = wrapFfi { res.takePlaintext() }
                Session(sess, revocations) to pt
            } finally {
                res.dispose()
                res.close()
            }
        }

        fun importSealed(
            cfg: NamespaceConfig,
            storageKey: ByteArray,
            blob: ByteArray,
            expected: SealedStateGuard,
            nowUnixS: ULong? = null,
            revocations: RevocationStore? = null,
        ): Pair<Session, SealedStateGuard> {
            val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
            val res = wrapFfi {
                ffiSessionImportSealedAt(cfg.raw, storageKey, blob, expected.raw, effNow, revocations?.raw)
            }
            return Session(res.session, revocations) to SealedStateGuard(res.guard)
        }
    }

    fun prepareResponderTurn() = wrapFfi { raw.prepareResponderTurn() }
    fun canSeal(): Boolean = wrapFfi { raw.canSeal() }

    fun seal(
        plaintext: ByteArray,
        theirBundleJson: String? = null,
        context: String? = null,
        nowUnixS: ULong? = null,
        revocations: RevocationStore? = null,
    ): ByteArray {
        val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
        val effRev = revocations ?: boundRevocations
        return wrapFfi { raw.sealAt(theirBundleJson, context, plaintext, effNow, effRev?.raw) }
    }

    fun open(
        envelope: ByteArray,
        nowUnixS: ULong? = null,
        revocations: RevocationStore? = null,
    ): SessionOpenOutcome {
        val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
        val effRev = revocations ?: boundRevocations
        val obj = ap2pGson.fromJson(wrapFfi { raw.openAtJson(envelope, effNow, effRev?.raw) }, JsonObject::class.java)
        return when (obj.get("status").asString) {
            "opened" -> SessionOpenOutcome.Opened(Base64.getDecoder().decode(obj.get("plaintext_b64").asString))
            "again" -> SessionOpenOutcome.Again
            else -> SessionOpenOutcome.Drop
        }
    }

    fun peerDelegationValid(nowUnixS: ULong? = null, revocations: RevocationStore? = null): Boolean {
        val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
        val effRev = revocations ?: boundRevocations
        return wrapFfi { raw.peerDelegationValid(effNow, effRev?.raw) }
    }

    fun matchesHeaderTag(envelope: ByteArray): Boolean = wrapFfi { raw.matchesHeaderTag(envelope) }
    fun safetyNumber(): String = wrapFfi { raw.safetyNumber() }
    fun safetyNumberGroups(): List<String> =
        ap2pGson.fromJson(wrapFfi { raw.safetyNumberJson() }, com.google.gson.JsonArray::class.java).map { it.asString }
    fun sessionHash(): ByteArray = Base64.getDecoder().decode(wrapFfi { raw.sessionHashB64() })
    fun peerIdentity(): Fingerprint? {
        val rawStr = wrapFfi { raw.peerIdentityJson() } ?: return null
        val obj = ap2pGson.fromJson(rawStr, JsonObject::class.java)
        return Fingerprint(obj.get("hex").asString, obj.get("emoji").asString)
    }
    fun peerDelegation(): PeerDelegationInfo? {
        val rawStr = wrapFfi { raw.peerDelegationJson() } ?: return null
        return PeerDelegationInfo.fromJson(ap2pGson.fromJson(rawStr, JsonObject::class.java))
    }

    fun exportSealed(storageKey: ByteArray, guard: SealedStateGuard): SealedExport {
        val obj = ap2pGson.fromJson(wrapFfi { raw.exportSealedJson(storageKey, guard.raw) }, JsonObject::class.java)
        return SealedExport(
            blob = Base64.getDecoder().decode(obj.get("blob_b64").asString),
            generation = obj.get("generation").asLong.toULong(),
            saveToken = Base64.getDecoder().decode(obj.get("save_token_b64").asString),
        )
    }

    override fun close() {
        raw.dispose()
    }

    override fun toString(): String = "<redacted>"
}

fun verifyIdentityAssertion(
    cfg: NamespaceConfig,
    roomId: String,
    peerId: String,
    rkB64url: String,
    assertionJson: String,
    nowUnixS: ULong? = null,
    revocations: RevocationStore? = null,
): Fingerprint? =
    verifyIdentityAssertionAt(cfg, roomId, peerId, rkB64url, assertionJson, nowUnixS, revocations)?.first

fun verifyIdentityAssertionAt(
    cfg: NamespaceConfig,
    roomId: String,
    peerId: String,
    rkB64url: String,
    assertionJson: String,
    nowUnixS: ULong? = null,
    revocations: RevocationStore? = null,
): Pair<Fingerprint, PeerDelegationInfo?>? {
    val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
    val raw = wrapFfi {
        ffiVerifyIdentityAssertionAtJson(cfg.raw, roomId, peerId, rkB64url, assertionJson, effNow, revocations?.raw)
    } ?: return null
    val obj = ap2pGson.fromJson(raw, JsonObject::class.java)
    val idObj = obj.getAsJsonObject("identity")
    val fp = Fingerprint(idObj.get("hex").asString, idObj.get("emoji").asString)
    val del = obj.get("delegation")?.takeIf { it.isJsonObject }?.let { PeerDelegationInfo.fromJson(it.asJsonObject) }
    return fp to del
}

fun pairingSafetyNumber(
    cfg: NamespaceConfig,
    rootEdPub: ByteArray,
    rootMldsaPub: ByteArray,
    reqJson: String,
): List<String> {
    val raw = wrapFfi { ffiPairingSafetyNumberJson(cfg.raw, rootEdPub, rootMldsaPub, reqJson) }
    return ap2pGson.fromJson(raw, com.google.gson.JsonArray::class.java).map { it.asString }
}

fun delegationCertHash(cfg: NamespaceConfig, certJson: String): ByteArray? {
    val raw = wrapFfi { ffiDelegationCertHashB64(cfg.raw, certJson) } ?: return null
    return Base64.getDecoder().decode(raw)
}

fun verifyDelegationCert(
    cfg: NamespaceConfig,
    certJson: String,
    requiredCap: UInt = CAP_ROOM,
    nowUnixS: ULong? = null,
    revocations: RevocationStore? = null,
): PeerDelegationInfo? {
    val effNow = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
    val raw = wrapFfi { ffiVerifyDelegationCertJson(cfg.raw, certJson, requiredCap, effNow, revocations?.raw) } ?: return null
    return PeerDelegationInfo.fromJson(ap2pGson.fromJson(raw, JsonObject::class.java))
}

fun verifyRevocationTombstone(cfg: NamespaceConfig, tombstoneJson: String): Fingerprint? {
    val raw = wrapFfi { ffiVerifyRevocationTombstoneJson(cfg.raw, tombstoneJson) } ?: return null
    val obj = ap2pGson.fromJson(raw, JsonObject::class.java)
    return Fingerprint(obj.get("hex").asString, obj.get("emoji").asString)
}

fun generatePeerId(): String = wrapFfi { ffiGeneratePeerId() }
fun isValidPeerId(peerId: String): Boolean = wrapFfi { ffiIsValidPeerId(peerId) }
fun deriveRoomId(secret: RoomSecret, cfg: NamespaceConfig): String = wrapFfi { ffiDeriveRoomId(secret.raw, cfg.raw) }
fun parsePublicBundleBase64Url(b64url: String): String? = wrapFfi { ffiParsePublicBundleB64url(b64url) }
fun scrubIceCandidate(candidate: String, allowDirect: Boolean): String? =
    wrapFfi { ffiScrubIceCandidate(candidate, allowDirect) }
fun sanitizeAndValidateSdp(sdp: String, allowDirect: Boolean): String? =
    wrapFfi { ffiSanitizeAndValidateSdp(sdp, allowDirect) }

data class SFrameKidParts(
    val epoch: ByteArray,
    val ratchetStep: UInt,
    val streamSlot: UByte,
)

data class SFrameHeader(
    val kidHex: String,
    val ctrHex: String,
    val encodedLen: UInt,
)

data class DerivedSFrameKey(
    val kidHex: String,
    val key: ByteArray,
    val salt: ByteArray,
) {
    override fun toString(): String = "DerivedSFrameKey(kidHex=$kidHex, key=<redacted>)"
}

data class MediaRtcPolicy(
    val allowed: Boolean,
    val relayOnly: Boolean,
)

fun sframeMakeKid(epoch: ByteArray, ratchetStep: UInt, streamSlot: UByte): String =
    wrapFfi { ffiSframeMakeKid(epoch, ratchetStep, streamSlot) }

fun sframeSplitKid(kidHex: String): SFrameKidParts {
    val p = wrapFfi { ffiSframeSplitKid(kidHex) }
    return SFrameKidParts(p.epoch, p.ratchetStep, p.streamSlot)
}

fun sframeEncodeHeader(kidHex: String, ctrHex: String): ByteArray =
    wrapFfi { ffiSframeEncodeHeader(kidHex, ctrHex) }

fun sframeDecodeHeader(bytes: ByteArray): SFrameHeader? {
    val h = ffiSframeDecodeHeader(bytes) ?: return null
    return SFrameHeader(h.kidHex, h.ctrHex, h.encodedLen)
}

class MediaEpochKey internal constructor(internal val raw: FfiMediaEpochKey) : AutoCloseable {
    fun epoch(): ByteArray = wrapFfi { raw.epoch() }
    fun gen(): ULong = wrapFfi { raw.gen() }
    fun senderPeerId(): String = wrapFfi { raw.senderPeerId() }
    fun deriveStepKey(ratchetStep: UInt, streamSlot: UByte): DerivedSFrameKey {
        val d = wrapFfi { raw.deriveStepKey(ratchetStep, streamSlot) }
        return DerivedSFrameKey(d.kidHex, d.key, d.salt)
    }
    override fun close() {
        runCatching { raw.dispose() }
        runCatching { raw.close() }
    }
    override fun toString(): String = "<redacted>"
}

class SFrameSender(epochKey: MediaEpochKey?, streamSlot: UByte) : AutoCloseable {
    internal val raw: FfiSFrameSender = if (epochKey != null) {
        wrapFfi { FfiSFrameSender(epochKey.raw, streamSlot) }
    } else {
        FfiSFrameSender.newEmpty(streamSlot)
    }

    fun isActive(): Boolean = wrapFfi { raw.isActive() }
    fun installEpoch(epochKey: MediaEpochKey): String = wrapFfi { raw.installEpoch(epochKey.raw) }
    fun ratchetForward(): String = wrapFfi { raw.ratchetForward() }
    fun clear() = wrapFfi { raw.clear() }
    fun seal(frame: ByteArray, metadata: ByteArray = ByteArray(0), unencryptedPrefixBytes: UInt = 0u): ByteArray =
        wrapFfi { raw.seal(frame, metadata, unencryptedPrefixBytes) }

    override fun close() {
        runCatching { raw.dispose() }
        runCatching { raw.close() }
    }
    override fun toString(): String = "<redacted>"
}

class SFrameReceiver(senderPeerId: String) : AutoCloseable {
    internal val raw: FfiSFrameReceiver = wrapFfi { FfiSFrameReceiver(senderPeerId) }

    fun installEpoch(
        epochKey: MediaEpochKey,
        nowMs: ULong = System.currentTimeMillis().toULong(),
        purgePrior: Boolean = false,
    ): Boolean = wrapFfi { raw.installEpoch(epochKey.raw, nowMs, purgePrior) }

    fun purgePriorEpochs() = wrapFfi { raw.purgePriorEpochs() }
    fun clear() = wrapFfi { raw.clear() }
    fun open(
        frame: ByteArray,
        metadata: ByteArray = ByteArray(0),
        unencryptedPrefixBytes: UInt = 0u,
        nowMs: ULong = System.currentTimeMillis().toULong(),
    ): ByteArray? = wrapFfi { raw.open(nowMs, frame, metadata, unencryptedPrefixBytes) }

    override fun close() {
        runCatching { raw.dispose() }
        runCatching { raw.close() }
    }
    override fun toString(): String = "<redacted>"
}
