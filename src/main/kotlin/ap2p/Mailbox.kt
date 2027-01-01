package ap2p

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonObject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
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

data class MailboxEndpoint(
    val baseUrl: String,
    val token: String? = null,
    val hostHeader: String? = null,
    val proxy: ProxyConfig? = null,
) {
    override fun toString(): String = "MailboxEndpoint(baseUrl=$baseUrl, <redacted>)"
}

data class MailboxPollResult(
    val messages: List<JsonElement>,
    val errors: List<String>,
)

private class MailboxEndpointState(
    val id: String,
    baseUrl: String,
    hostHeader: String?,
    proxy: ProxyConfig?,
    initialToken: String?,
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
) : Closeable {
    constructor(
        baseUrl: String,
        cfg: NamespaceConfig,
        secret: RoomSecret,
        rotation: MailboxRotation = MailboxRotation(),
        token: String? = null,
        hostHeader: String? = null,
        proxy: ProxyConfig? = null,
        revocations: RevocationStore? = null,
        pollTimeoutMs: Long = MAILBOX_POLL_TIMEOUT_MS,
    ) : this(
        endpoints = listOf(MailboxEndpoint(baseUrl, token, hostHeader, proxy)),
        cfg = cfg,
        secret = secret,
        rotation = rotation,
        revocations = revocations,
        pollTimeoutMs = pollTimeoutMs,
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
        }
        endpointStates = endpoints.mapIndexed { idx, ep ->
            if (ep.token != null && (ep.token.isEmpty() || hasCtlChar(ep.token))) {
                throw Ap2pException("invalid mailbox token")
            }
            val clean = ep.baseUrl.trimEnd('/')
            MailboxEndpointState(
                id = "$idx:$clean",
                baseUrl = clean,
                hostHeader = ep.hostHeader,
                proxy = ep.proxy,
                initialToken = ep.token,
            )
        }
    }

    private suspend fun ensureToken(ep: MailboxEndpointState): String = withContext(Dispatchers.IO) {
        val nowMs = System.currentTimeMillis().toDouble()
        val cur = ep.token
        if (cur != null && nowMs + 30_000.0 < ep.tokenExpiresMs) {
            return@withContext cur
        }
        val url = ep.baseHttpUrl.newBuilder().addPathSegment("mailbox-credentials").build()
        val req = Request.Builder()
            .url(url)
            .get()
            .build()
        ep.clientWithTimeoutMs(MAILBOX_META_TIMEOUT_MS).newCall(req).execute().use { resp ->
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
                        val tok = ensureToken(ep)
                        val url = ep.baseHttpUrl.newBuilder()
                            .addPathSegments("mailbox/v1/rooms")
                            .addPathSegment(roomId)
                            .addPathSegment("messages")
                            .build()
                        val req = Request.Builder()
                            .url(url)
                            .header("Authorization", "Bearer $tok")
                            .post(blob.toRequestBody("application/octet-stream".toMediaType()))
                            .build()
                        ep.clientWithTimeoutMs(mailboxDepositTimeoutMs(blob.size)).newCall(req).execute().use { resp ->
                            val body = readBodyLimited(resp).toString(Charsets.UTF_8)
                            if (!resp.isSuccessful) throw Ap2pException("mailbox deposit failed: HTTP ${resp.code}")
                            val seq = if (body.isBlank()) "" else ap2pGson.fromJson(body, JsonObject::class.java).get("seq")?.asString ?: ""
                            Result.success(seq)
                        }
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

    private suspend fun pollAll(): Pair<MailboxPollResult, Int> = withContext(Dispatchers.IO) {
        val nowS = (System.currentTimeMillis() / 1000L).toULong()
        data class PollBatch(val bucket: String, val oldest: String?, val itemsJson: String)
        data class EpFetch(val epId: String, val batches: List<PollBatch>, val errors: List<String>, val ok: Boolean)

        val epTargets = endpointStates.map { ep ->
            ep to runCatching {
                ap2pGson.fromJson(wrapFfi { engine.pollTargetsForJson(ep.id, nowS) }, JsonArray::class.java)
            }
        }
        val fetched = coroutineScope {
            epTargets.map { (ep, targetsRes) ->
                async {
                    val targets = targetsRes.getOrElse { e ->
                        return@async EpFetch(ep.id, emptyList(), listOf(e.message ?: e.toString()), false)
                    }
                    val epErrors = mutableListOf<String>()
                    val batches = mutableListOf<PollBatch>()
                    val tok = try {
                        ensureToken(ep)
                    } catch (e: Exception) {
                        return@async EpFetch(ep.id, emptyList(), listOf(e.message ?: e.toString()), false)
                    }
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
                        while (pages < MAILBOX_MAX_PAGES) {
                            val lim = maxOf(MAILBOX_SLOW_PAGE_LIMIT, ep.pageLimit)
                            val urlBuilder = ep.baseHttpUrl.newBuilder()
                                .addPathSegments("mailbox/v1/rooms")
                                .addPathSegment(roomId)
                                .addPathSegment("messages")
                                .addQueryParameter("after", cursor)
                                .addQueryParameter("limit", lim.toString())
                            val req = Request.Builder().url(urlBuilder.build()).header("Authorization", "Bearer $tok").get().build()
                            var retrySmall = false
                            var stopBucket = false
                            try {
                                ep.clientWithTimeoutMs(maxOf(50L, pollTimeoutMs)).newCall(req).execute().use { resp ->
                                    if ((resp.code == 408 || resp.code == 504) && lim > MAILBOX_SLOW_PAGE_LIMIT) {
                                        ep.pageLimit = MAILBOX_SLOW_PAGE_LIMIT
                                        retrySmall = true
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
                            if (retrySmall) continue
                            if (stopBucket || !epOk) break
                        }
                        if (!epOk) break
                        if (items.size() > 0 || oldest != null) {
                            batches.add(PollBatch(bucket, oldest, ap2pGson.toJson(items)))
                        }
                    }
                    EpFetch(ep.id, batches, epErrors, epOk)
                }
            }.awaitAll()
        }

        val out = mutableListOf<JsonElement>()
        val errors = mutableListOf<String>()
        var healthy = 0
        for (f in fetched) {
            var epOk = f.ok
            for (b in f.batches) {
                try {
                    val ingested = ap2pGson.fromJson(
                        wrapFfi { engine.ingestPolledForJson(f.epId, b.bucket, b.oldest, b.itemsJson) },
                        JsonArray::class.java,
                    )
                    if (revocations != null) {
                        for (m in ingested) {
                            if (m.isJsonObject) {
                                val mo = m.asJsonObject
                                val kind = mo.get("kind")?.takeIf { !it.isJsonNull }?.asString
                                val tomb = mo.get("tombstone")?.takeIf { it.isJsonObject }
                                if (kind == "revoke" && tomb != null) {
                                    runCatching { revocations.ingestTrackedJson(cfg, ap2pGson.toJson(tomb)) }
                                }
                            }
                        }
                    }
                    ingested.forEach { out.add(it) }
                } catch (e: Exception) {
                    epOk = false
                    errors.add(e.message ?: e.toString())
                    break
                }
            }
            errors.addAll(f.errors)
            if (epOk) healthy++
        }
        MailboxPollResult(out, errors) to healthy
    }

    suspend fun poll(): List<JsonElement> {
        val (res, healthy) = pollAll()
        if (endpointStates.size == 1) {
            if (res.errors.isNotEmpty()) {
                throw Ap2pException(res.errors.first())
            }
            return res.messages
        }
        if (healthy == 0) {
            throw Ap2pException(res.errors.firstOrNull() ?: "all mailbox endpoints failed")
        }
        return res.messages
    }

    suspend fun pollPartial(): MailboxPollResult = pollAll().first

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
