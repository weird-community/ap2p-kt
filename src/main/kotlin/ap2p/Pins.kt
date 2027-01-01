package ap2p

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
import uniffi.ap2p_ffi.FfiAp2fFrame
import uniffi.ap2p_ffi.blobMerkleProof
import uniffi.ap2p_ffi.blobMerkleRoot
import uniffi.ap2p_ffi.canonicalManifestCid
import uniffi.ap2p_ffi.cidv1FromBase32
import uniffi.ap2p_ffi.cidv1RawFromBytes
import uniffi.ap2p_ffi.cidv1ToBase32
import uniffi.ap2p_ffi.cidv1VerifyBytes
import uniffi.ap2p_ffi.decodeAp2fFrame
import uniffi.ap2p_ffi.decryptBlobChunk
import uniffi.ap2p_ffi.encodeAp2fFrame
import uniffi.ap2p_ffi.encryptBlobChunk
import uniffi.ap2p_ffi.generateBlobKey
import uniffi.ap2p_ffi.packEncryptedBlobToCar
import uniffi.ap2p_ffi.unpackAndDecryptCar
import uniffi.ap2p_ffi.validateBlobDescriptorJson
import uniffi.ap2p_ffi.validateBlobUrl
import uniffi.ap2p_ffi.verifyBlobMerkleProof
import uniffi.ap2p_ffi.verifyBlobPlaintext
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

const val DEFAULT_BLOB_CHUNK_SIZE: UInt = 65_536u
const val MIN_BLOB_CHUNK_SIZE: UInt = 4_096u
const val MAX_BLOB_CHUNK_SIZE: UInt = 1_048_576u
const val DEFAULT_MAX_CAR_BYTES: Int = 64 * 1024 * 1024
const val MAX_BLOB_BYTES: Long = 256L * 1024L * 1024L
private const val MAX_BLOB_CHUNKS: Int = 16_384
const val MAX_BLOCK_RESPONSE_BYTES: Int = 1_052_672
const val DEFAULT_MAX_STREAM_BLOB_BYTES: Long = 64L * 1024L * 1024L
const val DEFAULT_STREAM_WINDOW_CHUNKS: Int = 8
const val DEFAULT_MAX_CONCURRENT_TRANSFERS: Int = 8
const val DEFAULT_CHUNKED_CONCURRENCY: Int = 4
private const val PIN_META_TIMEOUT_SECONDS: Long = 30L
private const val PIN_MIN_TRANSFER_TIMEOUT_SECONDS: Long = 30L
private const val PIN_CALL_HEADROOM_SECONDS: Long = 15L
private const val PIN_MIN_BYTES_PER_SEC: Long = 65_536L
private const val PIN_BLOCK_MIN_BYTES_PER_SEC: Long = 1_024L

enum class PinTransferMode { AUTO, CAR, CHUNKED }

data class PinTransferOptions(
    val chunkSize: UInt = DEFAULT_BLOB_CHUNK_SIZE,
    val transferMode: PinTransferMode = PinTransferMode.AUTO,
    val concurrency: Int = DEFAULT_CHUNKED_CONCURRENCY,
    /**
     * Resume-only 44-byte base64url blob key. MUST only be reused when retrying
     * or resuming the exact same plaintext; reusing a key across distinct
     * plaintexts breaks ChaCha20-Poly1305 nonce uniqueness.
     */
    val keyB64Url: String? = null,
    val maxBytes: Long = 0L,
)

internal fun pinTransferTimeoutSeconds(numBytes: Int): Long {
    val n = maxOf(0, numBytes).toLong()
    return maxOf(PIN_MIN_TRANSFER_TIMEOUT_SECONDS, (n + PIN_MIN_BYTES_PER_SEC - 1L) / PIN_MIN_BYTES_PER_SEC) + PIN_CALL_HEADROOM_SECONDS
}

internal fun pinBlockTimeoutSeconds(numBytes: Int): Long {
    val n = maxOf(0, numBytes).toLong()
    return maxOf(PIN_MIN_TRANSFER_TIMEOUT_SECONDS, (n + PIN_BLOCK_MIN_BYTES_PER_SEC - 1L) / PIN_BLOCK_MIN_BYTES_PER_SEC) + PIN_CALL_HEADROOM_SECONDS
}

private fun estimatedCarBytes(size: Long, chunkSize: Long): Long {
    val cs = maxOf(MIN_BLOB_CHUNK_SIZE.toLong(), chunkSize)
    val n = if (size == 0L) 1L else (size + cs - 1L) / cs
    return size + n * 128L + 256L
}

private fun ap2bMerkleRoot(encChunks: List<ByteArray>): ByteArray {
    if (encChunks.isEmpty()) {
        return MessageDigest.getInstance("SHA-256").digest("ap2b-v1-empty".toByteArray(Charsets.UTF_8))
    }
    var level = encChunks.map { ct ->
        val md = MessageDigest.getInstance("SHA-256")
        md.update(0.toByte())
        md.update(ct)
        md.digest()
    }
    while (level.size > 1) {
        val next = ArrayList<ByteArray>((level.size + 1) / 2)
        var i = 0
        while (i < level.size) {
            if (i + 1 < level.size) {
                val md = MessageDigest.getInstance("SHA-256")
                md.update(1.toByte())
                md.update(level[i])
                md.update(level[i + 1])
                next.add(md.digest())
            } else {
                next.add(level[i])
            }
            i += 2
        }
        level = next
    }
    return level[0]
}

private class PinStatusException(
    val status: Int,
    val code: String,
    val missing: List<String>,
    message: String,
) : RuntimeException(message) {
    companion object {
        fun from(op: String, status: Int, body: ByteArray): PinStatusException {
            var code = ""
            val missing = mutableListOf<String>()
            runCatching {
                val obj = ap2pGson.fromJson(body.toString(Charsets.UTF_8), JsonObject::class.java)
                obj.get("error")?.takeIf { !it.isJsonNull }?.asString?.let { code = it }
                obj.getAsJsonArray("missing")?.forEach { el -> if (el.isJsonPrimitive) missing.add(el.asString) }
            }
            val msg = if (code.isNotEmpty()) "$op returned HTTP $status ($code)" else "$op returned HTTP $status"
            return PinStatusException(status, code, missing, msg)
        }
    }
}

private fun isTransportPinErr(e: Throwable): Boolean = when (e) {
    is kotlinx.coroutines.CancellationException -> false
    is java.io.IOException -> {
        val m = (e.message ?: "").lowercase()
        !m.contains("redirect") && !m.contains("exceeded") && !m.contains("digest") && !m.contains("merkle") && !m.contains("size limit")
    }
    else -> false
}

private fun isCarFallbackErr(e: Throwable): Boolean = when (e) {
    is kotlinx.coroutines.CancellationException -> false
    is PinStatusException -> e.status == 408 || e.status == 413 || e.status == 502 || e.status == 503 || e.status == 504
    else -> isTransportPinErr(e)
}

private fun isTransientPinErr(e: Throwable): Boolean = when (e) {
    is kotlinx.coroutines.CancellationException -> false
    is PinStatusException -> e.status == 408 || e.status == 429 || e.status == 500 || e.status == 502 || e.status == 503 || e.status == 504
    else -> isTransportPinErr(e)
}

private fun pinBackoffMs(status: Int?, attempt: Int): Long {
    val secs = if (status == 429) minOf(32L, 1L shl minOf(5, attempt)) else minOf(4L, 1L shl minOf(2, attempt))
    return secs * 1000L
}

private fun buildCanonicalManifest(cs: UInt, totalSize: Long, rootB64u: String, chunkCids: List<String>): Pair<String, ByteArray> {
    val expected = canonicalManifestCid(cs, totalSize.toULong(), rootB64u, chunkCids)
    val sb = StringBuilder()
    sb.append("{\"v\":1,\"chunk_size\":").append(cs)
        .append(",\"size\":").append(totalSize)
        .append(",\"merkle_root\":\"").append(rootB64u)
        .append("\",\"chunks\":[")
    chunkCids.forEachIndexed { i, c ->
        if (i > 0) sb.append(',')
        sb.append('"').append(c).append('"')
    }
    sb.append("]}")
    val raw = sb.toString().toByteArray(Charsets.UTF_8)
    val actual = cidv1ToBase32(cidv1RawFromBytes(raw))
    if (actual != expected) throw Ap2pException("manifest canonical CID mismatch")
    return actual to raw
}

private fun pinHasCtl(s: String): Boolean = s.any { it.code < 0x20 || it.code == 0x7f }

private fun readPinBodyLimited(resp: Response, maxBytes: Int): ByteArray {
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
            if (total > maxBytes) throw Ap2pException("response body exceeds $maxBytes bytes")
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}

data class BlobDescriptor(
    val v: Int,
    val cid: String,
    val key: String,
    val size: Long,
    val merkle_root: String,
    val chunk_size: Long,
    val url: String? = null,
) {
    override fun toString(): String = "BlobDescriptor(cid=$cid, size=$size, key=<redacted>)"
}

data class PinEndpoint(
    val baseUrl: String,
    val token: String? = null,
    val hostHeader: String? = null,
    val originHeader: String? = null,
    val proxy: ProxyConfig? = null,
) {
    override fun toString(): String = "PinEndpoint(baseUrl=$baseUrl, <redacted>)"
}

private class PinEndpointState(
    baseUrl: String,
    val hostHeader: String?,
    val originHeader: String?,
    proxy: ProxyConfig?,
    initialToken: String?,
) {
    val baseHttpUrl = baseUrl.trimEnd('/').toHttpUrl()
    val client = buildOkHttpClient(proxy, hostHeader)

    fun clientWithTimeout(totalSeconds: Long): okhttp3.OkHttpClient {
        val ioSec = minOf(maxOf(totalSeconds, PIN_META_TIMEOUT_SECONDS), 120L)
        return client.newBuilder()
            .callTimeout(totalSeconds, TimeUnit.SECONDS)
            .readTimeout(ioSec, TimeUnit.SECONDS)
            .writeTimeout(ioSec, TimeUnit.SECONDS)
            .build()
    }

    @Volatile
    var token: String? = initialToken

    @Volatile
    var tokenExpiresMs: Double = if (!initialToken.isNullOrBlank()) Double.POSITIVE_INFINITY else 0.0
}

object BlobCodec {
    fun generateKey(): String = generateBlobKey()

    fun packCar(plaintext: ByteArray, keyB64Url: String, chunkSize: UInt = DEFAULT_BLOB_CHUNK_SIZE): Pair<BlobDescriptor, ByteArray> {
        val packed = packEncryptedBlobToCar(plaintext, keyB64Url, chunkSize)
        val desc = ap2pGson.fromJson(packed.descriptorJson, BlobDescriptor::class.java)
        return desc to packed.carBytes
    }

    fun unpackCar(carBytes: ByteArray, desc: BlobDescriptor, maxCarBytes: Int = DEFAULT_MAX_CAR_BYTES): ByteArray {
        val clean = desc.copy(url = null)
        return unpackAndDecryptCar(carBytes, ap2pGson.toJson(clean), maxCarBytes.toUInt())
    }

    fun verifyPlaintext(desc: BlobDescriptor, plaintext: ByteArray): Boolean =
        verifyBlobPlaintext(ap2pGson.toJson(desc), plaintext)

    fun cidRaw(data: ByteArray): ByteArray = cidv1RawFromBytes(data)
    fun cidToBase32(cidBytes: ByteArray): String = cidv1ToBase32(cidBytes)
    fun cidFromBase32(cidStr: String): ByteArray = cidv1FromBase32(cidStr)
    fun cidVerify(cidBytes: ByteArray, data: ByteArray): Boolean = cidv1VerifyBytes(cidBytes, data)
    fun verifyMerkleProof(leaf: ByteArray, proof: ByteArray, root: ByteArray): Boolean =
        verifyBlobMerkleProof(leaf, proof, root)
    fun encodeAp2f(frame: FfiAp2fFrame): ByteArray = encodeAp2fFrame(frame)
    fun decodeAp2f(data: ByteArray): FfiAp2fFrame? = decodeAp2fFrame(data)
}

class PinClient(
    endpoints: List<PinEndpoint>,
    private val allowWireUrl: Boolean = false,
) {
    constructor(
        baseUrl: String,
        token: String? = null,
        hostHeader: String? = null,
        originHeader: String? = null,
        proxy: ProxyConfig? = null,
        allowWireUrl: Boolean = false,
    ) : this(listOf(PinEndpoint(baseUrl, token, hostHeader, originHeader, proxy)), allowWireUrl)

    private val states: List<PinEndpointState>

    init {
        if (endpoints.isEmpty()) throw Ap2pException("at least one pin endpoint is required")
        val anyProxy = endpoints.any { it.proxy != null }
        states = endpoints.map { ep ->
            if (ep.baseUrl.isBlank()) throw Ap2pException("pin endpoint baseUrl must not be empty")
            if (!validateBlobUrl(ep.baseUrl)) {
                throw Ap2pException("pin endpoint baseUrl must be https:// (or http:// for .onion or loopback) without userinfo")
            }
            val host = try { ep.baseUrl.trimEnd('/').toHttpUrl().host.trimEnd('.').lowercase() } catch (_: Exception) { "" }
            if (host.endsWith(".onion") && ep.proxy == null) {
                throw Ap2pException(".onion pin endpoint requires a proxy")
            }
            if (anyProxy && ep.proxy == null) {
                throw Ap2pException("cannot mix proxied and direct pin endpoints")
            }
            if (ep.hostHeader != null && pinHasCtl(ep.hostHeader)) throw Ap2pException("control character in hostHeader")
            if (ep.originHeader != null && pinHasCtl(ep.originHeader)) throw Ap2pException("control character in originHeader")
            if (ep.token != null && (ep.token.isEmpty() || pinHasCtl(ep.token))) throw Ap2pException("invalid pin token")
            PinEndpointState(ep.baseUrl, ep.hostHeader, ep.originHeader, ep.proxy, ep.token)
        }
    }

    override fun toString(): String = "PinClient(<redacted>)"

    private suspend fun ensureToken(ep: PinEndpointState): String = withContext(Dispatchers.IO) {
        val nowMs = System.currentTimeMillis().toDouble()
        val cur = ep.token
        if (!cur.isNullOrBlank() && nowMs + 30_000.0 < ep.tokenExpiresMs) {
            return@withContext cur
        }
        val url = ep.baseHttpUrl.newBuilder().addPathSegment("pin-credentials").build()
        val rb = Request.Builder().url(url).get()
        if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
        ep.clientWithTimeout(PIN_META_TIMEOUT_SECONDS).newCall(rb.build()).execute().use { resp ->
            val raw = readPinBodyLimited(resp, 65_536).toString(Charsets.UTF_8)
            if (!resp.isSuccessful) throw Ap2pException("pin-credentials failed: HTTP ${resp.code}")
            val obj = ap2pGson.fromJson(if (raw.isBlank()) "{}" else raw, JsonObject::class.java)
            val tok = obj.get("token")?.asString ?: throw Ap2pException("missing pin token")
            if (tok.isBlank() || pinHasCtl(tok)) throw Ap2pException("invalid pin token")
            val ttl = obj.get("ttl")?.asDouble ?: 3600.0
            ep.token = tok
            ep.tokenExpiresMs = nowMs + (if (ttl > 0) ttl else 3600.0) * 1000.0
            tok
        }
    }

    private fun invalidateToken(ep: PinEndpointState, used: String): Boolean {
        if (!ep.tokenExpiresMs.isFinite() || ep.tokenExpiresMs >= Double.MAX_VALUE * 0.5) return false
        synchronized(ep) {
            if (ep.token == used) {
                ep.token = null
                ep.tokenExpiresMs = 0.0
            }
        }
        return true
    }

    private fun prepareChunked(plaintext: ByteArray, key: String, cs: UInt): Triple<BlobDescriptor, ByteArray, List<Pair<String, ByteArray>>> {
        val totalSize = plaintext.size.toLong()
        val csInt = cs.toInt()
        val count = if (totalSize == 0L) 1 else ((totalSize + csInt - 1L) / csInt).toInt()
        val chunks = ArrayList<Pair<String, ByteArray>>(count)
        val encOnly = ArrayList<ByteArray>(count)
        val cids = ArrayList<String>(count)
        for (i in 0 until count) {
            val slice = if (totalSize == 0L) ByteArray(0) else plaintext.copyOfRange(i * csInt, minOf(plaintext.size, (i + 1) * csInt))
            val ct = encryptBlobChunk(key, cs, totalSize.toULong(), i.toUInt(), i + 1 == count, slice)
            val cid = cidv1ToBase32(cidv1RawFromBytes(ct))
            chunks.add(cid to ct)
            encOnly.add(ct)
            cids.add(cid)
        }
        val rootB64u = Base64.getUrlEncoder().withoutPadding().encodeToString(ap2bMerkleRoot(encOnly))
        val (manifestCid, manifestBytes) = buildCanonicalManifest(cs, totalSize, rootB64u, cids)
        val desc = BlobDescriptor(v = 1, cid = manifestCid, key = key, size = totalSize, merkle_root = rootB64u, chunk_size = cs.toLong())
        return Triple(desc, manifestBytes, chunks)
    }

    private suspend fun hasBlockOn(ep: PinEndpointState, cidStr: String): Boolean = runCatching {
        val tok = ensureToken(ep)
        val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
        val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").head()
        if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
        ep.clientWithTimeout(PIN_META_TIMEOUT_SECONDS).newCall(rb.build()).execute().use { it.code == 200 }
    }.getOrDefault(false)

    private suspend fun putBlockOn(ep: PinEndpointState, cidStr: String, data: ByteArray) {
        val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
        var lastErr: Exception? = null
        var refreshed = false
        var attempt = 0
        while (attempt < 7) {
            val tok = ensureToken(ep)
            try {
                val rb = Request.Builder()
                    .url(url)
                    .header("Authorization", "Bearer $tok")
                    .put(data.toRequestBody("application/octet-stream".toMediaType()))
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                var retryDelayMs: Long? = null
                var doRefresh = false
                ep.clientWithTimeout(pinBlockTimeoutSeconds(data.size)).newCall(rb.build()).execute().use { resp ->
                    if (resp.code == 200 || resp.code == 201) return
                    if (resp.code == 401 && !refreshed && invalidateToken(ep, tok)) {
                        doRefresh = true
                        return@use
                    }
                    val body = readPinBodyLimited(resp, 65_536)
                    val err = PinStatusException.from("PUT /pins/v1/blocks", resp.code, body)
                    if (resp.code == 429 && attempt < 6) {
                        lastErr = err
                        retryDelayMs = pinBackoffMs(429, attempt)
                    } else if (isTransientPinErr(err) && attempt < 2) {
                        lastErr = err
                        retryDelayMs = pinBackoffMs(resp.code, attempt)
                    } else {
                        throw err
                    }
                }
                if (doRefresh) { refreshed = true; continue }
                if (retryDelayMs != null) { kotlinx.coroutines.delay(retryDelayMs!!); attempt++; continue }
            } catch (e: Exception) {
                if (e is PinStatusException || !isTransientPinErr(e) || attempt >= 2) throw e
                lastErr = e
                kotlinx.coroutines.delay(pinBackoffMs(null, attempt))
                attempt++
            }
        }
        throw lastErr ?: Ap2pException("PUT /pins/v1/blocks failed")
    }

    private suspend fun commitManifestOn(ep: PinEndpointState, rootCid: String, manifestBytes: ByteArray) {
        val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/pins").addPathSegment(rootCid).build()
        var lastErr: Exception? = null
        var refreshed = false
        var attempt = 0
        while (attempt < 7) {
            val tok = ensureToken(ep)
            val rb = Request.Builder()
                .url(url)
                .header("Authorization", "Bearer $tok")
                .post(manifestBytes.toRequestBody("application/octet-stream".toMediaType()))
            if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
            var doRefresh = false
            var retryDelayMs: Long? = null
            ep.clientWithTimeout(pinBlockTimeoutSeconds(manifestBytes.size)).newCall(rb.build()).execute().use { resp ->
                if (resp.code == 200 || resp.code == 201) return
                if (resp.code == 401 && !refreshed && invalidateToken(ep, tok)) {
                    doRefresh = true
                    return@use
                }
                val body = readPinBodyLimited(resp, 262_144)
                val err = PinStatusException.from("POST /pins/v1/pins", resp.code, body)
                if (resp.code == 429 && attempt < 6) {
                    lastErr = err
                    retryDelayMs = pinBackoffMs(429, attempt)
                } else {
                    throw err
                }
            }
            if (doRefresh) { refreshed = true; continue }
            if (retryDelayMs != null) { kotlinx.coroutines.delay(retryDelayMs!!); attempt++; continue }
        }
        throw lastErr ?: Ap2pException("POST /pins/v1/pins failed")
    }

    suspend fun commitManifest(rootCid: String, manifestBytes: ByteArray) = withContext(Dispatchers.IO) {
        val expected = cidv1FromBase32(rootCid)
        if (!cidv1VerifyBytes(expected, manifestBytes)) throw Ap2pException("manifest bytes do not match rootCid")
        var ok = 0
        var lastErr: Exception? = null
        for (ep in states) {
            try {
                commitManifestOn(ep, rootCid, manifestBytes)
                ok++
            } catch (e: Exception) {
                lastErr = e
            }
        }
        if (ok == 0) throw lastErr ?: Ap2pException("commitManifest failed")
    }

    private suspend fun uploadChunkedTo(
        ep: PinEndpointState,
        rootCid: String,
        manifestBytes: ByteArray,
        chunks: List<Pair<String, ByteArray>>,
        concurrency: Int,
        probeFirst: Boolean,
    ) = coroutineScope {
        val seen = HashSet<String>()
        val unique = chunks.filter { seen.add(it.first) }
        val confirmed = HashSet<String>()
        val conc = concurrency.coerceIn(1, 8)
        for (repair in 0..1) {
            val todo = unique.filter { it.first !in confirmed }
            val doProbe = probeFirst || repair > 0
            for (batch in todo.chunked(conc)) {
                val done = batch.map { (cid, data) ->
                    async(Dispatchers.IO) {
                        if (!(doProbe && hasBlockOn(ep, cid))) {
                            putBlockOn(ep, cid, data)
                        }
                        cid
                    }
                }.awaitAll()
                confirmed.addAll(done)
            }
            try {
                commitManifestOn(ep, rootCid, manifestBytes)
                return@coroutineScope
            } catch (e: PinStatusException) {
                if (repair == 0 && e.status == 400 && e.code == "missing_blocks") {
                    if (e.missing.isEmpty()) confirmed.clear() else confirmed.removeAll(e.missing.toSet())
                    continue
                }
                throw e
            }
        }
    }

    suspend fun putBlob(plaintext: ByteArray, chunkSize: UInt = DEFAULT_BLOB_CHUNK_SIZE): BlobDescriptor =
        putBlobWithOptions(plaintext, PinTransferOptions(chunkSize = chunkSize, transferMode = PinTransferMode.AUTO))

    suspend fun putBlobChunked(plaintext: ByteArray, opts: PinTransferOptions = PinTransferOptions()): BlobDescriptor =
        putBlobWithOptions(plaintext, opts.copy(transferMode = PinTransferMode.CHUNKED))

    suspend fun putBlobWithOptions(plaintext: ByteArray, opts: PinTransferOptions = PinTransferOptions()): BlobDescriptor =
        withContext(Dispatchers.IO) {
            if (plaintext.size.toLong() > MAX_BLOB_BYTES) throw Ap2pException("blob exceeds 256 MiB limit")
            if (opts.chunkSize < MIN_BLOB_CHUNK_SIZE || opts.chunkSize > MAX_BLOB_CHUNK_SIZE) {
                throw Ap2pException("chunkSize must be between 4096 and 1048576")
            }
            val chunkCount = if (plaintext.isEmpty()) 1L else (plaintext.size.toLong() + opts.chunkSize.toLong() - 1L) / opts.chunkSize.toLong()
            if (chunkCount > MAX_BLOB_CHUNKS.toLong()) {
                throw Ap2pException("blob exceeds maximum chunk count (16384); increase chunkSize")
            }
            val trimmedKey = opts.keyB64Url?.trim()
            val callerKey = !trimmedKey.isNullOrEmpty()
            val key = if (callerKey) trimmedKey!! else generateBlobKey()
            val estCar = estimatedCarBytes(plaintext.size.toLong(), opts.chunkSize.toLong())
            val tryCar = opts.transferMode == PinTransferMode.CAR ||
                (opts.transferMode == PinTransferMode.AUTO && estCar <= DEFAULT_MAX_CAR_BYTES.toLong())
            var carPack: Pair<BlobDescriptor, ByteArray>? = null
            if (tryCar) {
                val p = BlobCodec.packCar(plaintext, key, opts.chunkSize)
                if (p.second.size <= DEFAULT_MAX_CAR_BYTES) carPack = p
                else if (opts.transferMode == PinTransferMode.CAR) throw Ap2pException("CAR exceeds 64 MiB limit")
            }
            var prepared: Triple<BlobDescriptor, ByteArray, List<Pair<String, ByteArray>>>? = null
            var ok = 0
            var lastErr: Exception? = null
            for (ep in states) {
                var fallback = false
                var epHandled = false
                if (carPack != null) {
                    var refreshed = false
                    for (attempt in 0..1) {
                        val tok = try { ensureToken(ep) } catch (e: Exception) { lastErr = e; epHandled = true; break }
                        try {
                            val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/car").build()
                            val rb = Request.Builder()
                                .url(url)
                                .header("Authorization", "Bearer $tok")
                                .post(carPack.second.toRequestBody("application/vnd.ipld.car".toMediaType()))
                            if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                            var doRefresh = false
                            ep.clientWithTimeout(pinTransferTimeoutSeconds(carPack.second.size)).newCall(rb.build()).execute().use { resp ->
                                if (resp.code == 200 || resp.code == 201) {
                                    ok++
                                    epHandled = true
                                    return@use
                                }
                                if (resp.code == 401 && !refreshed && invalidateToken(ep, tok)) {
                                    doRefresh = true
                                    return@use
                                }
                                val body = readPinBodyLimited(resp, 65_536)
                                val err = PinStatusException.from("POST /pins/v1/car", resp.code, body)
                                if (opts.transferMode == PinTransferMode.AUTO && isCarFallbackErr(err)) fallback = true
                                else { lastErr = err; epHandled = true }
                            }
                            if (doRefresh) { refreshed = true; continue }
                            break
                        } catch (e: Exception) {
                            if (opts.transferMode == PinTransferMode.AUTO && isCarFallbackErr(e)) fallback = true
                            else { lastErr = e; epHandled = true }
                            break
                        }
                    }
                    if (epHandled) continue
                }
                if (prepared == null) prepared = prepareChunked(plaintext, key, opts.chunkSize)
                try {
                    uploadChunkedTo(ep, prepared.first.cid, prepared.second, prepared.third, if (fallback) 1 else opts.concurrency, fallback || callerKey)
                    ok++
                } catch (e: Exception) {
                    lastErr = e
                }
            }
            if (ok == 0) throw lastErr ?: Ap2pException("all pin endpoints failed")
            prepared?.first ?: carPack!!.first
        }

    private suspend fun getBlockOn(ep: PinEndpointState, cidStr: String, maxBytes: Int): ByteArray {
        val expected = cidv1FromBase32(cidStr)
        val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
        var lastErr: Exception? = null
        var refreshed = false
        var attempt = 0
        while (attempt < 7) {
            val tok = ensureToken(ep)
            try {
                val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").get()
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                var doRefresh = false
                var retryDelayMs: Long? = null
                ep.clientWithTimeout(pinBlockTimeoutSeconds(maxBytes)).newCall(rb.build()).execute().use { resp ->
                    if (resp.code == 200) {
                        val body = readPinBodyLimited(resp, maxBytes)
                        if (!cidv1VerifyBytes(expected, body)) throw Ap2pException("block digest mismatch")
                        return body
                    }
                    if (resp.code == 401 && !refreshed && invalidateToken(ep, tok)) {
                        doRefresh = true
                        return@use
                    }
                    val body = readPinBodyLimited(resp, 65_536)
                    val err = PinStatusException.from("GET /pins/v1/blocks", resp.code, body)
                    if (resp.code == 429 && attempt < 6) {
                        lastErr = err
                        retryDelayMs = pinBackoffMs(429, attempt)
                    } else if (isTransientPinErr(err) && attempt < 2) {
                        lastErr = err
                        retryDelayMs = pinBackoffMs(resp.code, attempt)
                    } else {
                        throw err
                    }
                }
                if (doRefresh) { refreshed = true; continue }
                if (retryDelayMs != null) { kotlinx.coroutines.delay(retryDelayMs!!); attempt++; continue }
            } catch (e: Exception) {
                if (e is PinStatusException || !isTransientPinErr(e) || attempt >= 2) throw e
                lastErr = e
                kotlinx.coroutines.delay(pinBackoffMs(null, attempt))
                attempt++
            }
        }
        throw lastErr ?: Ap2pException("GET /pins/v1/blocks failed")
    }

    private suspend fun downloadChunkedFrom(ep: PinEndpointState, desc: BlobDescriptor, concurrency: Int): ByteArray = coroutineScope {
        val manifestBytes = getBlockOn(ep, desc.cid, MAX_BLOCK_RESPONSE_BYTES)
        val obj = ap2pGson.fromJson(manifestBytes.toString(Charsets.UTF_8), JsonObject::class.java)
        val v = obj.get("v")?.asInt
        val cs = obj.get("chunk_size")?.asLong
        val sz = obj.get("size")?.asLong
        val mr = obj.get("merkle_root")?.asString
        val arr = obj.getAsJsonArray("chunks") ?: throw Ap2pException("manifest missing chunks")
        if (v != 1 || cs != desc.chunk_size || sz != desc.size || mr != desc.merkle_root) {
            throw Ap2pException("manifest does not match descriptor")
        }
        val expectedCount = if (desc.size == 0L) 1 else ((desc.size + desc.chunk_size - 1L) / desc.chunk_size).toInt()
        if (arr.size() != expectedCount) throw Ap2pException("manifest chunk count mismatch")
        val chunkCids = arr.map { it.asString }
        val canonCid = canonicalManifestCid(desc.chunk_size.toUInt(), desc.size.toULong(), desc.merkle_root, chunkCids)
        if (canonCid != desc.cid) throw Ap2pException("manifest CID does not match descriptor")
        val maxChunkBytes = desc.chunk_size.toInt() + 16
        val conc = concurrency.coerceIn(1, 8)
        val encChunks = ArrayList<ByteArray>(expectedCount)
        for (batch in chunkCids.chunked(conc)) {
            val got = batch.map { cid -> async(Dispatchers.IO) { getBlockOn(ep, cid, maxChunkBytes) } }.awaitAll()
            encChunks.addAll(got)
        }
        // Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
        val expectedRoot = Base64.getUrlDecoder().decode(desc.merkle_root)
        val computedRoot = ap2bMerkleRoot(encChunks)
        if (!MessageDigest.isEqual(computedRoot, expectedRoot)) {
            throw Ap2pException("blob merkle_root mismatch")
        }
        val out = ByteArrayOutputStream(desc.size.toInt())
        for (i in 0 until expectedCount) {
            val pt = decryptBlobChunk(desc.key, desc.chunk_size.toUInt(), desc.size.toULong(), i.toUInt(), i + 1 == expectedCount, encChunks[i])
                ?: throw Ap2pException("chunk decryption failed")
            out.write(pt)
        }
        val res = out.toByteArray()
        if (res.size.toLong() != desc.size) throw Ap2pException("decrypted blob size mismatch")
        res
    }

    suspend fun getBlob(desc: BlobDescriptor, maxCarBytes: Int = 0): ByteArray =
        getBlobWithOptions(desc, PinTransferOptions(maxBytes = maxCarBytes.toLong(), transferMode = PinTransferMode.AUTO))

    suspend fun getBlobChunked(desc: BlobDescriptor, opts: PinTransferOptions = PinTransferOptions()): ByteArray =
        getBlobWithOptions(desc, opts.copy(transferMode = PinTransferMode.CHUNKED))

    suspend fun getBlobWithOptions(desc: BlobDescriptor, opts: PinTransferOptions = PinTransferOptions()): ByteArray =
        withContext(Dispatchers.IO) {
            val clean = if (allowWireUrl) desc else desc.copy(url = null)
            cidv1FromBase32(clean.cid)
            val effMax = if (opts.maxBytes > 0L) minOf(opts.maxBytes, MAX_BLOB_BYTES) else MAX_BLOB_BYTES
            if (clean.v != 1 || clean.chunk_size < MIN_BLOB_CHUNK_SIZE.toLong() || clean.chunk_size > MAX_BLOB_CHUNK_SIZE.toLong() || clean.size < 0L || clean.size > effMax) {
                throw Ap2pException("invalid blob descriptor or size exceeds maxBytes")
            }
            val carCap = minOf(effMax, DEFAULT_MAX_CAR_BYTES.toLong()).toInt()
            val estCar = estimatedCarBytes(clean.size, clean.chunk_size)
            val tryCar = opts.transferMode == PinTransferMode.CAR ||
                (opts.transferMode == PinTransferMode.AUTO && estCar <= carCap.toLong())
            val carTimeoutBytes = minOf(carCap.toLong(), estCar + 65_536L).toInt()
            var lastErr: Exception? = null
            for (ep in states) {
                var fallback = false
                var epHandled = false
                if (tryCar) {
                    var refreshed = false
                    for (attempt in 0..1) {
                        val tok = try { ensureToken(ep) } catch (e: Exception) { lastErr = e; epHandled = true; break }
                        try {
                            val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/car").addPathSegment(clean.cid).build()
                            val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").get()
                            if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                            var body200: ByteArray? = null
                            var doRefresh = false
                            ep.clientWithTimeout(pinTransferTimeoutSeconds(carTimeoutBytes)).newCall(rb.build()).execute().use { resp ->
                                if (resp.code == 200) {
                                    body200 = readPinBodyLimited(resp, carCap)
                                } else if (resp.code == 401 && !refreshed && invalidateToken(ep, tok)) {
                                    doRefresh = true
                                } else {
                                    val body = readPinBodyLimited(resp, 65_536)
                                    val err = PinStatusException.from("GET /pins/v1/car", resp.code, body)
                                    if (opts.transferMode == PinTransferMode.AUTO && isCarFallbackErr(err)) fallback = true
                                    else { lastErr = err; epHandled = true }
                                }
                            }
                            if (doRefresh) { refreshed = true; continue }
                            val rawCar = body200
                            if (rawCar != null) {
                                try {
                                    return@withContext BlobCodec.unpackCar(rawCar, clean, carCap)
                                } catch (e: Exception) {
                                    lastErr = e
                                    epHandled = true
                                    break
                                }
                            }
                            break
                        } catch (e: Exception) {
                            if (opts.transferMode == PinTransferMode.AUTO && isCarFallbackErr(e)) fallback = true
                            else { lastErr = e; epHandled = true }
                            break
                        }
                    }
                }
                if (epHandled || (!fallback && opts.transferMode == PinTransferMode.CAR)) continue
                try {
                    return@withContext downloadChunkedFrom(ep, clean, if (fallback) 1 else opts.concurrency)
                } catch (e: Exception) {
                    lastErr = e
                }
            }
            throw lastErr ?: Ap2pException("blob not found on any pin endpoint")
        }

    suspend fun putBlock(data: ByteArray): String = withContext(Dispatchers.IO) {
        val cidStr = cidv1ToBase32(cidv1RawFromBytes(data))
        var ok = 0
        var lastErr: Exception? = null
        for (ep in states) {
            try {
                val tok = ensureToken(ep)
                val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
                val rb = Request.Builder()
                    .url(url)
                    .header("Authorization", "Bearer $tok")
                    .put(data.toRequestBody("application/octet-stream".toMediaType()))
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                ep.clientWithTimeout(pinBlockTimeoutSeconds(data.size)).newCall(rb.build()).execute().use { resp ->
                    if (resp.code == 200 || resp.code == 201) ok++
                    else lastErr = Ap2pException("PUT /pins/v1/blocks returned HTTP ${resp.code}")
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        if (ok == 0) throw lastErr ?: Ap2pException("all pin endpoints failed")
        cidStr
    }

    suspend fun getBlock(cidStr: String): ByteArray = withContext(Dispatchers.IO) {
        val expected = cidv1FromBase32(cidStr)
        var lastErr: Exception? = null
        for (ep in states) {
            try {
                val tok = ensureToken(ep)
                val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
                val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").get()
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                ep.clientWithTimeout(pinBlockTimeoutSeconds(MAX_BLOCK_RESPONSE_BYTES)).newCall(rb.build()).execute().use { resp ->
                    if (resp.code != 200) {
                        lastErr = Ap2pException("GET /pins/v1/blocks returned HTTP ${resp.code}")
                        return@use
                    }
                    val body = readPinBodyLimited(resp, MAX_BLOCK_RESPONSE_BYTES)
                    if (!cidv1VerifyBytes(expected, body)) {
                        lastErr = Ap2pException("block digest mismatch")
                        return@use
                    }
                    return@withContext body
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        throw lastErr ?: Ap2pException("block not found on any pin endpoint")
    }

    suspend fun hasBlock(cidStr: String): Boolean = withContext(Dispatchers.IO) {
        cidv1FromBase32(cidStr)
        for (ep in states) {
            try {
                val tok = ensureToken(ep)
                val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/blocks").addPathSegment(cidStr).build()
                val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").head()
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                ep.clientWithTimeout(PIN_META_TIMEOUT_SECONDS).newCall(rb.build()).execute().use { resp ->
                    if (resp.code == 200) return@withContext true
                }
            } catch (_: Exception) {}
        }
        false
    }

    suspend fun deletePin(cidStr: String) = withContext(Dispatchers.IO) {
        cidv1FromBase32(cidStr)
        var ok = false
        var lastErr: Exception? = null
        for (ep in states) {
            try {
                val tok = ensureToken(ep)
                val url = ep.baseHttpUrl.newBuilder().addPathSegments("pins/v1/pins").addPathSegment(cidStr).build()
                val rb = Request.Builder().url(url).header("Authorization", "Bearer $tok").delete()
                if (!ep.originHeader.isNullOrBlank()) rb.header("Origin", ep.originHeader)
                ep.clientWithTimeout(PIN_META_TIMEOUT_SECONDS).newCall(rb.build()).execute().use { resp ->
                    if (resp.code == 200 || resp.code == 204) ok = true
                    else lastErr = Ap2pException("DELETE /pins/v1/pins returned HTTP ${resp.code}")
                }
            } catch (e: Exception) {
                lastErr = e
            }
        }
        if (!ok) throw lastErr ?: Ap2pException("deletePin failed")
    }
}

private fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(it) }

class BlobSender(
    val targetPeer: String,
    plaintext: ByteArray,
    chunkSize: UInt = DEFAULT_BLOB_CHUNK_SIZE,
    private val windowChunks: Int = DEFAULT_STREAM_WINDOW_CHUNKS,
) {
    val transferId: ByteArray = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val transferIdHex: String = transferId.toHexLower()
    val descriptor: BlobDescriptor
    private val encChunks: List<ByteArray>
    private val proofs: List<ByteArray>
    private var nextToSend = 0
    private var rangeEnd: Int
    private var acked = 0
    private var highWaterSent = 0
    private var rangeRequests = 0
    private val maxRangeRequests: Int

    init {
        val key = generateBlobKey()
        val totalSize = plaintext.size.toLong()
        val cs = chunkSize.toInt()
        val count = if (totalSize == 0L) 1 else ((totalSize + cs - 1) / cs).toInt()
        val chunks = mutableListOf<ByteArray>()
        val chunkCids = mutableListOf<String>()
        for (i in 0 until count) {
            val slice = if (totalSize == 0L) ByteArray(0)
            else plaintext.copyOfRange(i * cs, minOf(plaintext.size, (i + 1) * cs))
            val ct = encryptBlobChunk(key, chunkSize, totalSize.toULong(), i.toUInt(), i + 1 == count, slice)
            chunks.add(ct)
            chunkCids.add(cidv1ToBase32(cidv1RawFromBytes(ct)))
        }
        val rootBytes = blobMerkleRoot(chunks)
        val rootB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(rootBytes)
        val manifestCid = canonicalManifestCid(chunkSize, totalSize.toULong(), rootB64Url, chunkCids)
        descriptor = BlobDescriptor(1, manifestCid, key, totalSize, rootB64Url, cs.toLong(), null)
        encChunks = chunks
        proofs = (0 until count).map { blobMerkleProof(chunks, it.toUInt()) }
        rangeEnd = count
        maxRangeRequests = maxOf(16, count * 2)
    }

    fun offerFrame(): ByteArray = encodeAp2fFrame(
        FfiAp2fFrame(1u, transferId, 0u, encChunks.size.toUInt(), targetPeer, ap2pGson.toJson(descriptor).toByteArray(Charsets.UTF_8))
    )

    fun handleFrame(fromPeer: String, raw: ByteArray): List<ByteArray> {
        return try {
            if (fromPeer != targetPeer) emptyList()
            else {
                val f = decodeAp2fFrame(raw) ?: return emptyList()
                if (!f.transferId.contentEquals(transferId)) return emptyList()
                val tp = f.targetPeer
                if (tp.isNullOrEmpty() || tp == targetPeer) return emptyList()
                when (f.kind.toInt()) {
                    2 -> if (f.body.size == 8 && rangeRequests < maxRangeRequests) {
                        val bb = ByteBuffer.wrap(f.body)
                        val start = bb.int
                        val end = minOf(bb.int, encChunks.size)
                        if (start < 0 || start >= end) emptyList()
                        else {
                            rangeRequests++
                            nextToSend = start
                            rangeEnd = end
                            acked = start
                            highWaterSent = maxOf(highWaterSent, start)
                            drainWindow()
                        }
                    } else emptyList()
                    4 -> if (f.body.size == 4) {
                        val nxt = ByteBuffer.wrap(f.body).int
                        if (nxt < 0 || nxt > highWaterSent || nxt <= acked) emptyList()
                        else {
                            acked = nxt
                            if (acked == encChunks.size && highWaterSent == encChunks.size) {
                                listOf(encodeAp2fFrame(FfiAp2fFrame(5u, transferId, acked.toUInt(), acked.toUInt(), targetPeer, ByteArray(0))))
                            } else drainWindow()
                        }
                    } else emptyList()
                    else -> emptyList()
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun drainWindow(): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        val w = maxOf(1, windowChunks)
        while (nextToSend < rangeEnd && nextToSend >= acked && (nextToSend - acked) < w && out.size < w) {
            val i = nextToSend++
            highWaterSent = maxOf(highWaterSent, nextToSend)
            val pr = proofs[i]
            val ct = encChunks[i]
            val body = ByteArray(2 + pr.size + ct.size)
            body[0] = ((pr.size ushr 8) and 0xff).toByte()
            body[1] = (pr.size and 0xff).toByte()
            System.arraycopy(pr, 0, body, 2, pr.size)
            System.arraycopy(ct, 0, body, 2 + pr.size, ct.size)
            out.add(encodeAp2fFrame(FfiAp2fFrame(3u, transferId, i.toUInt(), encChunks.size.toUInt(), targetPeer, body)))
        }
        return out
    }
}

private class IncomingTransfer(
    val fromPeer: String,
    val tidHex: String,
    val tid: ByteArray,
    val desc: BlobDescriptor,
    val expectedRoot: ByteArray,
    val totalChunks: Int,
    val seq: Long,
) {
    val chunks = mutableMapOf<Int, Pair<String, ByteArray>>()
    var complete = false
    fun nextContiguous(): Int {
        var n = 0
        while (chunks.containsKey(n)) n++
        return n
    }
}

class BlobReceiver(
    private val selfPeer: String,
    private val maxBlobBytes: Long = DEFAULT_MAX_STREAM_BLOB_BYTES,
    private val maxConcurrent: Int = DEFAULT_MAX_CONCURRENT_TRANSFERS,
) {
    private val lock = Any()
    private val perPeerCap = maxOf(1, maxConcurrent)
    private var seq = 0L
    private val transfers = mutableMapOf<String, IncomingTransfer>()

    private fun evictForPeerLocked(peer: String) {
        fun evictFrom(targetPeer: String): Boolean {
            val victim = transfers.entries
                .filter { it.value.fromPeer == targetPeer }
                .minWithOrNull(compareBy({ if (it.value.complete) 1 else 0 }, { it.value.seq }))
                ?.key ?: return false
            transfers.remove(victim)
            return true
        }
        if (transfers.values.count { it.fromPeer == peer } >= perPeerCap) {
            if (evictFrom(peer)) return
        }
        if (transfers.size >= perPeerCap * 8) {
            val heavy = transfers.values.groupingBy { it.fromPeer }.eachCount().maxByOrNull { it.value }?.key
            if (heavy != null) evictFrom(heavy)
        }
    }

    fun resumeRequest(tidHex: String): ByteArray? = synchronized(lock) {
        val tr = transfers.values.filter { it.tidHex == tidHex && !it.complete }.maxByOrNull { it.seq }
            ?: return@synchronized null
        val start = tr.nextContiguous()
        val body = ByteBuffer.allocate(8).putInt(start).putInt(tr.totalChunks).array()
        encodeAp2fFrame(FfiAp2fFrame(2u, tr.tid, start.toUInt(), tr.totalChunks.toUInt(), tr.fromPeer, body))
    }

    fun takeCompleted(tidHex: String): ByteArray? = synchronized(lock) {
        val entry = transfers.entries.filter { it.value.tidHex == tidHex && it.value.complete }.maxByOrNull { it.value.seq }
            ?: return@synchronized null
        val tr = transfers.remove(entry.key) ?: return@synchronized null
        val out = ByteArrayOutputStream(tr.desc.size.toInt())
        for (i in 0 until tr.totalChunks) {
            out.write(tr.chunks[i]?.second ?: return@synchronized null)
        }
        out.toByteArray()
    }

    fun handleFrame(fromPeer: String, raw: ByteArray): Pair<List<ByteArray>, String?> {
        return try {
            if (fromPeer.isEmpty() || fromPeer == selfPeer) return emptyList<ByteArray>() to null
            val f = decodeAp2fFrame(raw) ?: return emptyList<ByteArray>() to null
            if (f.targetPeer != selfPeer) return emptyList<ByteArray>() to null
            val tidHex = f.transferId.toHexLower()
            val slotKey = "$fromPeer|$tidHex"
            synchronized(lock) {
                when (f.kind.toInt()) {
                    1 -> {
                        val canon = validateBlobDescriptorJson(f.body, maxBlobBytes.toULong(), false)
                            ?: return emptyList<ByteArray>() to null
                        val desc = ap2pGson.fromJson(canon, BlobDescriptor::class.java)
                        val existing = transfers[slotKey]
                        if (existing != null) {
                            if (existing.complete) return emptyList<ByteArray>() to null
                            val start = existing.nextContiguous()
                            val body = ByteBuffer.allocate(8).putInt(start).putInt(existing.totalChunks).array()
                            return listOf(encodeAp2fFrame(FfiAp2fFrame(2u, existing.tid, start.toUInt(), existing.totalChunks.toUInt(), fromPeer, body))) to null
                        }
                        evictForPeerLocked(fromPeer)
                        val root = Base64.getUrlDecoder().decode(desc.merkle_root)
                        if (root.size != 32) return emptyList<ByteArray>() to null
                        val total = if (desc.size == 0L) 1 else ((desc.size + desc.chunk_size - 1) / desc.chunk_size).toInt()
                        seq++
                        transfers[slotKey] = IncomingTransfer(fromPeer, tidHex, f.transferId, desc, root, total, seq)
                        val body = ByteBuffer.allocate(8).putInt(0).putInt(total).array()
                        listOf(encodeAp2fFrame(FfiAp2fFrame(2u, f.transferId, 0u, total.toUInt(), fromPeer, body))) to null
                    }
                    3 -> {
                        val tr = transfers[slotKey] ?: return emptyList<ByteArray>() to null
                        val idx = f.index.toInt()
                        if (tr.complete || idx < 0 || idx >= tr.totalChunks || f.body.size < 2) {
                            return emptyList<ByteArray>() to null
                        }
                        val plen = ((f.body[0].toInt() and 0xff) shl 8) or (f.body[1].toInt() and 0xff)
                        if (f.body.size < 2 + plen) return emptyList<ByteArray>() to null
                        val proof = f.body.copyOfRange(2, 2 + plen)
                        val ct = f.body.copyOfRange(2 + plen, f.body.size)
                        if (!verifyBlobMerkleProof(ct, proof, tr.expectedRoot)) return emptyList<ByteArray>() to null
                        val pt = decryptBlobChunk(
                            tr.desc.key,
                            tr.desc.chunk_size.toUInt(),
                            tr.desc.size.toULong(),
                            idx.toUInt(),
                            idx + 1 == tr.totalChunks,
                            ct,
                        ) ?: return emptyList<ByteArray>() to null
                        if (!tr.chunks.containsKey(idx)) {
                            tr.chunks[idx] = cidv1ToBase32(cidv1RawFromBytes(ct)) to pt
                        }
                        val nxt = tr.nextContiguous()
                        var done: String? = null
                        if (nxt == tr.totalChunks) {
                            val cids = (0 until tr.totalChunks).map { tr.chunks[it]!!.first }
                            val expectedCid = canonicalManifestCid(
                                tr.desc.chunk_size.toUInt(),
                                tr.desc.size.toULong(),
                                tr.desc.merkle_root,
                                cids,
                            )
                            if (expectedCid != tr.desc.cid) {
                                transfers.remove(slotKey)
                                return emptyList<ByteArray>() to null
                            }
                            tr.complete = true
                            done = tidHex
                        }
                        val ackBody = ByteBuffer.allocate(4).putInt(nxt).array()
                        listOf(encodeAp2fFrame(FfiAp2fFrame(4u, tr.tid, nxt.toUInt(), tr.totalChunks.toUInt(), fromPeer, ackBody))) to done
                    }
                    6 -> {
                        transfers.remove(slotKey)
                        emptyList<ByteArray>() to null
                    }
                    else -> emptyList<ByteArray>() to null
                }
            }
        } catch (_: Exception) {
            emptyList<ByteArray>() to null
        }
    }
}
