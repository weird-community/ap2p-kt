package ap2p

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import uniffi.ap2p_ffi.FfiMailboxEngine
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InterruptedIOException
import java.math.BigInteger
import java.net.SocketTimeoutException
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlin.math.ceil
import kotlin.math.floor

private const val MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024
private const val MAILBOX_META_TIMEOUT_MS = 30_000L
private const val MAILBOX_POLL_TIMEOUT_MS = 60_000L
private const val MAILBOX_DEFAULT_PAGE_LIMIT = 50
private const val MAILBOX_SLOW_PAGE_LIMIT = 5
private const val MAILBOX_MAX_PAGES = 64

private fun mailboxDepositTimeoutMs(numBytes: Int): Long {
    val n = maxOf(0, numBytes).toLong()
    return maxOf(30_000L, ((n + 1023L) / 1024L) * 1000L) + 15_000L
}

private fun isTimeoutException(e: Throwable): Boolean =
    e is SocketTimeoutException || e is InterruptedIOException ||
        (e.message?.contains("timeout", ignoreCase = true) == true) ||
        (e.message?.contains("timed out", ignoreCase = true) == true)

private fun hasCtlChar(s: String): Boolean = s.any { it.code < 0x20 || it.code == 0x7f }

private fun readBodyLimited(resp: Response, maxBytes: Int = MAX_HTTP_BODY_BYTES): ByteArray {
    val body = resp.body ?: return ByteArray(0)
    val contentLen = body.contentLength()
    if (contentLen > maxBytes) {
        throw Ap2pException("response body exceeds $maxBytes bytes")
    }
    body.byteStream().use { inp ->
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16_384)
        var total = 0
        while (true) {
            val n = inp.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw Ap2pException("response body exceeds $maxBytes bytes")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}

data class MailboxToken(
    val token: String,
    val expiresAtMs: Long,
    val room: String? = null,
) {
    override fun toString(): String = "MailboxToken(<redacted>)"
}

interface MailboxTokenProvider {
    suspend fun token(baseUrl: String, room: String? = null): MailboxToken
    suspend fun invalidate(baseUrl: String, room: String? = null, failedToken: String? = null)
}

class OpenMintMailboxTokenProvider(
    private val originHeader: String? = null,
    private val hostHeader: String? = null,
    internal val proxy: ProxyConfig? = null,
    private val ttlSeconds: Int? = null,
    private val scopeToRoom: Boolean = false,
    private val renewBeforeMs: Long = 300_000L,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) : MailboxTokenProvider {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()
    private val cache = mutableMapOf<String, MailboxToken>()
    private val inflight = mutableMapOf<String, CompletableDeferred<MailboxToken>>()
    private val client = buildOkHttpClient(proxy, hostHeader)
        .newBuilder()
        .callTimeout(MAILBOX_META_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .readTimeout(MAILBOX_META_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .build()

    private fun cacheKey(baseUrl: String, room: String?): String {
        val norm = baseUrl.trimEnd('/')
        return if (scopeToRoom && !room.isNullOrEmpty()) "$norm|$room" else "$norm|*"
    }

    override suspend fun token(baseUrl: String, room: String?): MailboxToken {
        val norm = baseUrl.trimEnd('/')
        if (isOnionUrl(norm) && proxy == null) {
            throw Ap2pException(".onion mailbox-credentials endpoint requires a proxy")
        }
        val key = cacheKey(norm, room)
        val deferred: CompletableDeferred<MailboxToken>
        val owner: Boolean
        mutex.withLock {
            val cached = cache[key]
            if (cached != null && (cached.expiresAtMs - nowMs()) > maxOf(0L, renewBeforeMs)) {
                return cached
            }
            val existing = inflight[key]
            if (existing != null) {
                deferred = existing
                owner = false
            } else {
                deferred = CompletableDeferred()
                inflight[key] = deferred
                owner = true
            }
        }
        if (owner) {
            scope.launch {
                try {
                    val minted = run {
                        val urlBuilder = "$norm/mailbox-credentials".toHttpUrl().newBuilder()
                        if (scopeToRoom && !room.isNullOrEmpty()) urlBuilder.addQueryParameter("room", room)
                        if (ttlSeconds != null) urlBuilder.addQueryParameter("ttl", ttlSeconds.toString())
                        val reqBuilder = Request.Builder().url(urlBuilder.build()).get()
                        if (!originHeader.isNullOrEmpty()) reqBuilder.header("Origin", originHeader)
                        client.newCall(reqBuilder.build()).execute().use { resp ->
                            val raw = readBodyLimited(resp, 65_536).toString(Charsets.UTF_8)
                            if (!resp.isSuccessful) throw Ap2pException("mailbox mint failed: HTTP ${resp.code}")
                            val obj = ap2pGson.fromJson(if (raw.isBlank()) "{}" else raw, JsonObject::class.java)
                                ?: throw Ap2pException("invalid mailbox mint JSON")
                            val tok = obj.get("token")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
                                ?: throw Ap2pException("missing mailbox token")
                            if (tok.isBlank() || hasCtlChar(tok)) throw Ap2pException("invalid mailbox token")
                            val expEl = obj.get("expires_at")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }
                            val expMs = if (expEl != null && expEl.asDouble.isFinite()) {
                                floor(expEl.asDouble * 1000.0).toLong()
                            } else {
                                val rawTtl = obj.get("ttl")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asDouble
                                    ?: obj.get("ttl_s")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.asDouble
                                    ?: 3600.0
                                val ttl = if (rawTtl.isFinite()) rawTtl.coerceIn(0.0, 86_400.0) else 3600.0
                                nowMs() + (ttl * 1000.0).toLong()
                            }
                            MailboxToken(tok, expMs, obj.get("room")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString)
                        }
                    }
                    withContext(NonCancellable) {
                        mutex.withLock {
                            cache[key] = minted
                            if (inflight[key] === deferred) inflight.remove(key)
                        }
                        deferred.complete(minted)
                    }
                } catch (t: Throwable) {
                    withContext(NonCancellable) {
                        mutex.withLock {
                            if (inflight[key] === deferred) inflight.remove(key)
                        }
                        deferred.completeExceptionally(t)
                    }
                }
            }
        }
        return deferred.await()
    }

    override suspend fun invalidate(baseUrl: String, room: String?, failedToken: String?) {
        val key = cacheKey(baseUrl, room)
        mutex.withLock {
            val cur = cache[key]
            if (failedToken != null && cur != null && cur.token != failedToken) return
            cache.remove(key)
        }
    }
}

class CustomMailboxTokenProvider(
    private val fetcher: suspend (baseUrl: String, room: String?) -> MailboxToken,
    private val scopeToRoom: Boolean = false,
    private val renewBeforeMs: Long = 30_000L,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) : MailboxTokenProvider {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()
    private val cache = mutableMapOf<String, MailboxToken>()
    private val inflight = mutableMapOf<String, CompletableDeferred<MailboxToken>>()

    private fun cacheKey(baseUrl: String, room: String?): String {
        val norm = baseUrl.trimEnd('/')
        return if (scopeToRoom && !room.isNullOrEmpty()) "$norm|$room" else "$norm|*"
    }

    override suspend fun token(baseUrl: String, room: String?): MailboxToken {
        val norm = baseUrl.trimEnd('/')
        val key = cacheKey(norm, room)
        val deferred: CompletableDeferred<MailboxToken>
        val owner: Boolean
        mutex.withLock {
            val cached = cache[key]
            if (cached != null && (cached.expiresAtMs - nowMs()) > maxOf(0L, renewBeforeMs)) {
                return cached
            }
            val existing = inflight[key]
            if (existing != null) {
                deferred = existing
                owner = false
            } else {
                deferred = CompletableDeferred()
                inflight[key] = deferred
                owner = true
            }
        }
        if (owner) {
            scope.launch {
                try {
                    val minted = fetcher(norm, if (scopeToRoom) room else null)
                    withContext(NonCancellable) {
                        mutex.withLock {
                            cache[key] = minted
                            if (inflight[key] === deferred) inflight.remove(key)
                        }
                        deferred.complete(minted)
                    }
                } catch (t: Throwable) {
                    withContext(NonCancellable) {
                        mutex.withLock {
                            if (inflight[key] === deferred) inflight.remove(key)
                        }
                        deferred.completeExceptionally(t)
                    }
                }
            }
        }
        return deferred.await()
    }

    override suspend fun invalidate(baseUrl: String, room: String?, failedToken: String?) {
        val key = cacheKey(baseUrl, room)
        mutex.withLock {
            val cur = cache[key]
            if (failedToken != null && cur != null && cur.token != failedToken) return
            cache.remove(key)
        }
    }
}

data class MailboxEndpoint(
    val baseUrl: String,
    val token: String? = null,
    val hostHeader: String? = null,
    val originHeader: String? = null,
    val tokenProvider: MailboxTokenProvider? = null,
    val proxy: ProxyConfig? = null,
) {
    override fun toString(): String = "MailboxEndpoint(baseUrl=$baseUrl, <redacted>)"
}

data class MailboxEnvelope(
    val endpointIndex: Int,
    val bucket: String,
    val seq: String,
    val kind: String,
    val payload: JsonElement,
    val id: String? = null,
    val timestampMs: Long? = null,
    val binaryData: ByteArray? = null,
)

data class MailboxReplayOptions(
    val bucket: String? = null,
    val after: String? = null,
    val before: String? = null,
    val limit: Int = MAILBOX_DEFAULT_PAGE_LIMIT,
    val endpointIndex: Int = 0,
)

data class MailboxReplayPage(
    val items: List<MailboxEnvelope>,
    val hasMore: Boolean,
    val oldestSeq: String?,
    val latestSeq: String?,
    val gap: Boolean,
)

data class MailboxEnvelopePollResult(
    val messages: List<MailboxEnvelope>,
    val errors: List<String>,
)

data class MailboxPollResult(
    val messages: List<JsonElement>,
    val errors: List<String>,
)

internal fun toMailboxEnvelope(epIdx: Int, bucket: String, seq: String, value: JsonElement): MailboxEnvelope =
    runCatching {
        if (value.isJsonObject) {
            val o = value.asJsonObject
            val kind = o.get("kind")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString ?: "msg"
            val id = o.get("id")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
            val ts = o.get("ts")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.let { runCatching { it.asLong }.getOrNull() }
                ?: o.get("timestamp_ms")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isNumber }?.let { runCatching { it.asLong }.getOrNull() }
            val bin = if (kind == "bin") {
                o.get("d")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString?.let {
                    runCatching { Base64.getDecoder().decode(it) }.getOrNull()
                }
            } else null
            MailboxEnvelope(epIdx, bucket, seq, kind, value, id, ts, bin)
        } else {
            MailboxEnvelope(epIdx, bucket, seq, "msg", value)
        }
    }.getOrElse { MailboxEnvelope(epIdx, bucket, seq, "msg", value) }

private fun normalizeDecSeq(s: String, label: String): String {
    val d = s.trim()
    if (d.isEmpty() || !d.all { it in '0'..'9' }) {
        throw Ap2pException("$label must be an unsigned decimal integer string")
    }
    return d.trimStart('0').ifEmpty { "0" }
}

private class MailboxEndpointState(
    val index: Int,
    val id: String,
    baseUrl: String,
    hostHeader: String?,
    val originHeader: String?,
    proxy: ProxyConfig?,
    initialToken: String?,
    val tokenProvider: MailboxTokenProvider?,
) {
    val baseHttpUrl = baseUrl.trimEnd('/').toHttpUrl()
    val client = buildOkHttpClient(proxy, hostHeader)
    @Volatile
    var token: String? = initialToken
    @Volatile
    var tokenExpiresMs: Double = if (initialToken != null) Double.MAX_VALUE else 0.0
    @Volatile
    var pageLimit: Int = MAILBOX_DEFAULT_PAGE_LIMIT

    fun clientWithTimeoutMs(totalMs: Long): okhttp3.OkHttpClient {
        val ioMs = minOf(maxOf(totalMs, 1_000L), 120_000L)
        return client.newBuilder()
            .callTimeout(totalMs, TimeUnit.MILLISECONDS)
            .readTimeout(ioMs, TimeUnit.MILLISECONDS)
            .writeTimeout(ioMs, TimeUnit.MILLISECONDS)
            .build()
    }
}

class MailboxClient(
    endpoints: List<MailboxEndpoint>,
    private val cfg: NamespaceConfig,
    secret: RoomSecret,
    rotation: MailboxRotation = MailboxRotation(),
    private val revocations: RevocationStore? = null,
    private val pollTimeoutMs: Long = MAILBOX_POLL_TIMEOUT_MS,
    cursorsJson: String? = null,
) : Closeable {
    constructor(
        baseUrl: String,
        cfg: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation = MailboxRotation(),
        token: String? = null,
        hostHeader: String? = null,
        originHeader: String? = null,
        tokenProvider: MailboxTokenProvider? = null,
        proxy: ProxyConfig? = null,
        revocations: RevocationStore? = null,
        pollTimeoutMs: Long = MAILBOX_POLL_TIMEOUT_MS,
        cursorsJson: String? = null,
    ) : this(
        endpoints = listOf(MailboxEndpoint(baseUrl, token, hostHeader, originHeader, tokenProvider, proxy)),
        cfg = cfg,
        secret = secret,
        rotation = rotation,
        revocations = revocations,
        pollTimeoutMs = pollTimeoutMs,
        cursorsJson = cursorsJson,
    )

    private val endpointStates: List<MailboxEndpointState>
    private val engine: FfiMailboxEngine = wrapFfi {
        FfiMailboxEngine(cfg.raw, secret.raw, rotation.mode, rotation.lookbackDays)
    }

    init {
        if (endpoints.isEmpty()) {
            throw Ap2pException("at least one mailbox endpoint is required")
        }
        val anyProxy = endpoints.any { it.proxy != null }
        for (ep in endpoints) {
            if (ep.baseUrl.isBlank()) {
                throw Ap2pException("mailbox endpoint baseUrl must not be empty")
            }
            if (isOnionUrl(ep.baseUrl) && ep.proxy == null) {
                throw Ap2pException(".onion mailbox endpoint requires a proxy")
            }
            if (anyProxy && ep.proxy == null) {
                throw Ap2pException("cannot mix proxied and direct mailbox endpoints")
            }
            if (ep.tokenProvider is OpenMintMailboxTokenProvider && ep.tokenProvider.proxy != ep.proxy) {
                throw Ap2pException("token provider proxy configuration must match mailbox endpoint proxy")
            }
            if (ep.originHeader != null && hasCtlChar(ep.originHeader)) {
                throw Ap2pException("control character in origin header")
            }
        }
        endpointStates = endpoints.mapIndexed { idx, ep ->
            if (ep.token != null && (ep.token.isEmpty() || hasCtlChar(ep.token))) {
                throw Ap2pException("invalid mailbox token")
            }
            val clean = ep.baseUrl.trimEnd('/')
            MailboxEndpointState(
                index = idx,
                id = "$idx:$clean",
                baseUrl = clean,
                hostHeader = ep.hostHeader,
                originHeader = ep.originHeader,
                proxy = ep.proxy,
                initialToken = ep.token,
                tokenProvider = ep.tokenProvider,
            )
        }
        if (!cursorsJson.isNullOrEmpty()) {
            importCursorsJson(cursorsJson)
        }
    }

    fun exportCursorsJson(): String = wrapFfi { engine.exportCursorsJson() }

    fun importCursorsJson(cursorsJson: String) {
        wrapFfi { engine.importCursorsJson(cursorsJson) }
    }

    fun setCursor(bucket: String, seqDecimal: String, endpointIndex: Int = 0) {
        if (endpointIndex < 0 || endpointIndex >= endpointStates.size) {
            throw Ap2pException("invalid endpoint index: $endpointIndex")
        }
        wrapFfi { engine.setCursorFor(endpointStates[endpointIndex].id, bucket, seqDecimal) }
    }

    fun activeBuckets(nowUnixS: ULong? = null, endpointIndex: Int = 0): List<String> {
        if (endpointIndex < 0 || endpointIndex >= endpointStates.size) {
            throw Ap2pException("invalid endpoint index: $endpointIndex")
        }
        val ts = nowUnixS ?: (System.currentTimeMillis() / 1000L).toULong()
        val arr = ap2pGson.fromJson(
            wrapFfi { engine.pollTargetsForJson(endpointStates[endpointIndex].id, ts) },
            JsonArray::class.java,
        )
        return arr.map { it.asJsonObject.get("bucket").asString }
    }

    private suspend fun ensureToken(ep: MailboxEndpointState, room: String? = null): String {
        ep.tokenProvider?.let { return it.token(ep.baseHttpUrl.toString().trimEnd('/'), room).token }
        return withContext(Dispatchers.IO) {
            val nowMs = System.currentTimeMillis().toDouble()
            val cur = ep.token
            if (cur != null && nowMs + 30_000.0 < ep.tokenExpiresMs) {
                return@withContext cur
            }
            val url = ep.baseHttpUrl.newBuilder().addPathSegment("mailbox-credentials").build()
            val reqBuilder = Request.Builder().url(url).get()
            if (!ep.originHeader.isNullOrEmpty()) reqBuilder.header("Origin", ep.originHeader)
            ep.clientWithTimeoutMs(MAILBOX_META_TIMEOUT_MS).newCall(reqBuilder.build()).execute().use { resp ->
                val raw = readBodyLimited(resp).toString(Charsets.UTF_8)
                if (!resp.isSuccessful) throw Ap2pException("mailbox mint failed: HTTP ${resp.code}")
                val obj = ap2pGson.fromJson(if (raw.isBlank()) "{}" else raw, JsonObject::class.java)
                val tok = obj.get("token")?.asString ?: throw Ap2pException("missing mailbox token")
                if (tok.isEmpty() || hasCtlChar(tok)) throw Ap2pException("invalid mailbox token")
                val ttl = obj.get("ttl")?.asDouble ?: obj.get("ttl_s")?.asDouble ?: 3600.0
                ep.token = tok
                ep.tokenExpiresMs = nowMs + ttl * 1000.0
                tok
            }
        }
    }

    private suspend fun invalidateToken(ep: MailboxEndpointState, room: String?, failedToken: String) {
        ep.tokenProvider?.let {
            it.invalidate(ep.baseHttpUrl.toString().trimEnd('/'), room, failedToken)
            return
        }
        if (ep.token == failedToken && ep.tokenExpiresMs != Double.MAX_VALUE) {
            ep.token = null
            ep.tokenExpiresMs = 0.0
        }
    }

    suspend fun depositJson(payload: Any): String {
        val inner = mapOf("kind" to "msg", "payload" to payload)
        return depositInner(ap2pGson.toJson(inner))
    }

    suspend fun depositBinary(data: ByteArray): String {
        val inner = mapOf("kind" to "bin", "d" to Base64.getEncoder().encodeToString(data))
        return depositInner(ap2pGson.toJson(inner))
    }

    suspend fun depositRevocationJson(tombstoneJson: String): String = withContext(Dispatchers.IO) {
        val nowS = (System.currentTimeMillis() / 1000L).toULong()
        val dep = ap2pGson.fromJson(
            wrapFfi { engine.buildRevocationDepositJson(nowS, tombstoneJson) },
            JsonObject::class.java,
        )
        sendDeposit(dep)
    }

    private suspend fun depositInner(innerJson: String): String = withContext(Dispatchers.IO) {
        val nowS = (System.currentTimeMillis() / 1000L).toULong()
        val dep = ap2pGson.fromJson(wrapFfi { engine.buildDepositJson(nowS, innerJson) }, JsonObject::class.java)
        sendDeposit(dep)
    }

    private suspend fun sendDeposit(dep: JsonObject): String = withContext(Dispatchers.IO) {
        val roomId = dep.get("mailbox_room_id").asString
        val blob = Base64.getDecoder().decode(dep.get("blob_b64").asString)
        val results = coroutineScope {
            endpointStates.map { ep ->
                async {
                    try {
                        var lastSeq: String? = null
                        for (attempt in 0..1) {
                            val tok = ensureToken(ep, roomId)
                            val url = ep.baseHttpUrl.newBuilder()
                                .addPathSegments("mailbox/v1/rooms")
                                .addPathSegment(roomId)
                                .addPathSegment("messages")
                                .build()
                            val reqBuilder = Request.Builder()
                                .url(url)
                                .header("Authorization", "Bearer $tok")
                                .post(blob.toRequestBody("application/octet-stream".toMediaType()))
                            if (!ep.originHeader.isNullOrEmpty()) reqBuilder.header("Origin", ep.originHeader)
                            var retry401 = false
                            ep.clientWithTimeoutMs(mailboxDepositTimeoutMs(blob.size)).newCall(reqBuilder.build()).execute().use { resp ->
                                if (resp.code == 401 && attempt == 0) {
                                    retry401 = true
                                    return@use
                                }
                                val body = readBodyLimited(resp).toString(Charsets.UTF_8)
                                if (!resp.isSuccessful) throw Ap2pException("mailbox deposit failed: HTTP ${resp.code}")
                                lastSeq = if (body.isBlank()) "" else ap2pGson.fromJson(body, JsonObject::class.java).get("seq")?.asString ?: ""
                            }
                            if (retry401) {
                                invalidateToken(ep, roomId, tok)
                                continue
                            }
                            break
                        }
                        Result.success(lastSeq ?: throw Ap2pException("mailbox deposit unauthorized"))
                    } catch (e: Exception) {
                        Result.failure(e)
                    }
                }
            }.awaitAll()
        }
        var firstSeq: String? = null
        var lastError: Throwable? = null
        for (r in results) {
            r.fold(
                onSuccess = { if (firstSeq == null) firstSeq = it },
                onFailure = { lastError = it },
            )
        }
        firstSeq ?: throw (lastError ?: Ap2pException("all mailbox endpoints failed"))
    }

    private suspend fun pollAllEnvelopes(allowPartial: Boolean): Pair<MailboxEnvelopePollResult, Int> = withContext(Dispatchers.IO) {
        val nowS = (System.currentTimeMillis() / 1000L).toULong()
        data class PollBatch(val bucket: String, val oldest: String?, val itemsJson: String)
        data class EpFetch(val epIdx: Int, val epId: String, val batches: List<PollBatch>, val errors: List<String>, val ok: Boolean)

        val epTargets = endpointStates.map { ep ->
            ep to runCatching {
                ap2pGson.fromJson(wrapFfi { engine.pollTargetsForJson(ep.id, nowS) }, JsonArray::class.java)
            }
        }
        val fetched = coroutineScope {
            epTargets.map { (ep, targetsRes) ->
                async {
                    val targets = targetsRes.getOrElse { e ->
                        return@async EpFetch(ep.index, ep.id, emptyList(), listOf(e.message ?: e.toString()), false)
                    }
                    val epErrors = mutableListOf<String>()
                    val batches = mutableListOf<PollBatch>()
                    var epOk = true
                    for (el in targets) {
                        val t = el.asJsonObject
                        val bucket = t.get("bucket").asString
                        val roomId = t.get("mailbox_room_id").asString
                        var cursor = t.get("after_seq")?.takeIf { !it.isJsonNull }?.asString ?: "0"
                        var oldest: String? = null
                        val items = JsonArray()
                        var bucketBytes = 0L
                        var pages = 0
                        var authRetried = false
                        while (pages < MAILBOX_MAX_PAGES) {
                            val tok = try {
                                ensureToken(ep, roomId)
                            } catch (e: Exception) {
                                epOk = false
                                epErrors.add(e.message ?: e.toString())
                                break
                            }
                            val lim = maxOf(MAILBOX_SLOW_PAGE_LIMIT, ep.pageLimit)
                            val urlBuilder = ep.baseHttpUrl.newBuilder()
                                .addPathSegments("mailbox/v1/rooms")
                                .addPathSegment(roomId)
                                .addPathSegment("messages")
                                .addQueryParameter("after", cursor)
                                .addQueryParameter("limit", lim.toString())
                            val reqBuilder = Request.Builder().url(urlBuilder.build()).header("Authorization", "Bearer $tok").get()
                            if (!ep.originHeader.isNullOrEmpty()) reqBuilder.header("Origin", ep.originHeader)
                            var retrySmall = false
                            var retry401 = false
                            var stopBucket = false
                            try {
                                ep.clientWithTimeoutMs(maxOf(50L, pollTimeoutMs)).newCall(reqBuilder.build()).execute().use { resp ->
                                    if ((resp.code == 408 || resp.code == 504) && lim > MAILBOX_SLOW_PAGE_LIMIT) {
                                        ep.pageLimit = MAILBOX_SLOW_PAGE_LIMIT
                                        retrySmall = true
                                        return@use
                                    }
                                    if (resp.code == 401 && !authRetried) {
                                        authRetried = true
                                        retry401 = true
                                        return@use
                                    }
                                    if (resp.code == 404) {
                                        stopBucket = true
                                        return@use
                                    }
                                    val raw = readBodyLimited(resp).toString(Charsets.UTF_8)
                                    if (!resp.isSuccessful) {
                                        epOk = false
                                        epErrors.add("mailbox poll failed: HTTP ${resp.code}")
                                        stopBucket = true
                                        return@use
                                    }
                                    val obj = ap2pGson.fromJson(if (raw.isBlank()) "{}" else raw, JsonObject::class.java)
                                    if (oldest == null) {
                                        oldest = obj.get("oldest_seq")?.takeIf { !it.isJsonNull }?.asString
                                    }
                                    val msgs = obj.getAsJsonArray("messages") ?: JsonArray()
                                    val curNum = cursor.toBigIntegerOrNull() ?: BigInteger.ZERO
                                    var maxNum = curNum
                                    var maxStr: String? = null
                                    for (m in msgs) {
                                        val mo = m.asJsonObject
                                        val seqStr = mo.get("seq").asString
                                        val plStr = mo.get("payload").asString
                                        items.add(JsonObject().apply {
                                            addProperty("seq", seqStr)
                                            addProperty("payload_b64", plStr)
                                        })
                                        bucketBytes += (plStr.length.toLong() * 3L) / 4L
                                        val sn = seqStr.toBigIntegerOrNull()
                                        if (sn != null && sn > maxNum) {
                                            maxNum = sn
                                            maxStr = seqStr
                                        }
                                    }
                                    pages++
                                    val hasMore = obj.get("has_more")?.takeIf { !it.isJsonNull }?.asBoolean ?: false
                                    if (hasMore && maxStr != null && maxNum > curNum && bucketBytes < 16L * 1024L * 1024L) {
                                        cursor = maxStr
                                    } else {
                                        stopBucket = true
                                    }
                                }
                            } catch (e: Exception) {
                                if (isTimeoutException(e) && lim > MAILBOX_SLOW_PAGE_LIMIT) {
                                    ep.pageLimit = MAILBOX_SLOW_PAGE_LIMIT
                                    continue
                                }
                                epOk = false
                                epErrors.add(e.message ?: e.toString())
                                break
                            }
                            if (retry401) {
                                invalidateToken(ep, roomId, tok)
                                continue
                            }
                            if (retrySmall) continue
                            if (stopBucket || !epOk) break
                        }
                        if (!epOk) break
                        if (items.size() > 0 || oldest != null) {
                            batches.add(PollBatch(bucket, oldest, ap2pGson.toJson(items)))
                        }
                    }
                    EpFetch(ep.index, ep.id, batches, epErrors, epOk)
                }
            }.awaitAll()
        }

        val healthyCount = fetched.count { it.ok }
        val singleFailed = endpointStates.size == 1 && fetched.any { it.errors.isNotEmpty() }
        if (!allowPartial && (singleFailed || healthyCount == 0)) {
            val errs = fetched.flatMap { it.errors }
            return@withContext MailboxEnvelopePollResult(emptyList(), errs) to healthyCount
        }
        val out = mutableListOf<MailboxEnvelope>()
        val errors = mutableListOf<String>()
        for (f in fetched) {
            if (allowPartial || f.ok) {
                for (b in f.batches) {
                    try {
                        val ingested = ap2pGson.fromJson(
                            wrapFfi { engine.ingestPolledItemsForJson(f.epId, b.bucket, b.oldest, b.itemsJson) },
                            JsonArray::class.java,
                        )
                        for (it in ingested) {
                            val io = it.asJsonObject
                            val valEl = io.get("value") ?: continue
                            if (revocations != null && valEl.isJsonObject) {
                                val mo = valEl.asJsonObject
                                val kind = mo.get("kind")?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString
                                val tomb = mo.get("tombstone")?.takeIf { it.isJsonObject }
                                if (kind == "revoke" && tomb != null) {
                                    runCatching { revocations.ingestTrackedJson(cfg, ap2pGson.toJson(tomb)) }
                                }
                            }
                            out.add(toMailboxEnvelope(f.epIdx, io.get("bucket").asString, io.get("seq").asString, valEl))
                        }
                    } catch (e: Exception) {
                        errors.add(e.message ?: e.toString())
                        break
                    }
                }
            }
            errors.addAll(f.errors)
        }
        MailboxEnvelopePollResult(out, errors) to healthyCount
    }

    suspend fun pollMessages(): List<MailboxEnvelope> {
        val (res, healthy) = pollAllEnvelopes(allowPartial = false)
        if (endpointStates.size == 1) {
            if (res.errors.isNotEmpty()) throw Ap2pException(res.errors.first())
            return res.messages
        }
        if (healthy == 0) {
            throw Ap2pException(res.errors.firstOrNull() ?: "all mailbox endpoints failed")
        }
        return res.messages
    }

    suspend fun pollMessagesPartial(): MailboxEnvelopePollResult = pollAllEnvelopes(allowPartial = true).first

    suspend fun poll(): List<JsonElement> = pollMessages().map { it.payload }

    suspend fun pollPartial(): MailboxPollResult {
        val r = pollMessagesPartial()
        return MailboxPollResult(r.messages.map { it.payload }, r.errors)
    }

    suspend fun replay(options: MailboxReplayOptions = MailboxReplayOptions()): MailboxReplayPage = withContext(Dispatchers.IO) {
        if (options.endpointIndex < 0 || options.endpointIndex >= endpointStates.size) {
            throw Ap2pException("invalid endpoint index: ${options.endpointIndex}")
        }
        val ep = endpointStates[options.endpointIndex]
        val targets = ap2pGson.fromJson(
            wrapFfi { engine.pollTargetsForJson(ep.id, (System.currentTimeMillis() / 1000L).toULong()) },
            JsonArray::class.java,
        )
        val target = if (options.bucket != null) {
            targets.map { it.asJsonObject }.firstOrNull { it.get("bucket").asString == options.bucket }
                ?: throw Ap2pException("inactive bucket: ${options.bucket}")
        } else {
            targets.lastOrNull()?.asJsonObject ?: throw Ap2pException("no active buckets")
        }
        val bucket = target.get("bucket").asString
        val roomId = target.get("mailbox_room_id").asString
        if (options.after != null && options.before != null) {
            throw Ap2pException("pass either after or before, not both")
        }
        val aNorm = options.after?.let { normalizeDecSeq(it, "after") }
        val bNorm = options.before?.let { normalizeDecSeq(it, "before") }
        val lim = options.limit.coerceIn(1, 500)
        val ub = ep.baseHttpUrl.newBuilder()
            .addPathSegments("mailbox/v1/rooms")
            .addPathSegment(roomId)
            .addPathSegment("messages")
            .addQueryParameter("limit", lim.toString())
        if (aNorm != null) ub.addQueryParameter("after", aNorm)
        if (bNorm != null) ub.addQueryParameter("before", bNorm)
        val url = ub.build()
        var respCode = 0
        var respBody = ""
        for (attempt in 0..1) {
            val tok = ensureToken(ep, roomId)
            val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").get()
            if (!ep.originHeader.isNullOrEmpty()) rb.header("Origin", ep.originHeader)
            var retry401 = false
            ep.clientWithTimeoutMs(maxOf(50L, pollTimeoutMs)).newCall(rb.build()).execute().use { resp ->
                if (resp.code == 401 && attempt == 0) {
                    retry401 = true
                    return@use
                }
                respCode = resp.code
                respBody = readBodyLimited(resp).toString(Charsets.UTF_8)
            }
            if (retry401) {
                invalidateToken(ep, roomId, tok)
                continue
            }
            break
        }
        if (respCode == 404) {
            val gap = aNorm != null && (aNorm.toBigIntegerOrNull() ?: BigInteger.ZERO) > BigInteger.ZERO
            return@withContext MailboxReplayPage(emptyList(), false, null, null, gap)
        }
        if (respCode !in 200..299) throw Ap2pException("mailbox replay failed: HTTP $respCode")
        val obj = ap2pGson.fromJson(if (respBody.isBlank()) "{}" else respBody, JsonObject::class.java)
        val oldest = obj.get("oldest_seq")?.takeIf { !it.isJsonNull }?.asString
        val latest = obj.get("latest_seq")?.takeIf { !it.isJsonNull }?.asString
        val gap = if (aNorm != null && oldest != null) {
            val aBig = aNorm.toBigIntegerOrNull()
            val oBig = oldest.toBigIntegerOrNull()
            aBig != null && oBig != null && oBig > aBig.add(BigInteger.ONE)
        } else false
        val items = mutableListOf<MailboxEnvelope>()
        val msgs = obj.getAsJsonArray("messages") ?: JsonArray()
        for (m in msgs) {
            val mo = m.asJsonObject
            val seqStr = mo.get("seq")?.takeIf { !it.isJsonNull }?.asString ?: continue
            val plStr = mo.get("payload")?.takeIf { !it.isJsonNull }?.asString ?: continue
            val blob = runCatching { Base64.getDecoder().decode(plStr) }.getOrNull() ?: continue
            val opened = wrapFfi { engine.openBlobInBucketJson(bucket, blob) } ?: continue
            runCatching { ap2pGson.fromJson(opened, JsonElement::class.java) }.getOrNull()?.let {
                items.add(toMailboxEnvelope(options.endpointIndex, bucket, seqStr, it))
            }
        }
        MailboxReplayPage(
            items = items,
            hasMore = obj.get("has_more")?.takeIf { !it.isJsonNull }?.asBoolean ?: false,
            oldestSeq = oldest,
            latestSeq = latest,
            gap = gap,
        )
    }

    override fun close() {
        for (ep in endpointStates) {
            ep.token = null
            ep.tokenExpiresMs = 0.0
            runCatching {
                ep.client.dispatcher.executorService.shutdown()
                ep.client.connectionPool.evictAll()
            }
        }
        engine.dispose()
        engine.close()
    }

    override fun toString(): String = "<redacted>"
}
