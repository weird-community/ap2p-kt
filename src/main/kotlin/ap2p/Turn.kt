package ap2p

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import java.io.ByteArrayOutputStream
import java.util.concurrent.TimeUnit

private const val TURN_TIMEOUT_MS = 15_000L
private const val TURN_MAX_BODY_BYTES = 65_536

data class TurnIceServer(
    val urls: List<String>,
    val username: String,
    val credential: String,
) {
    override fun toString(): String = "TurnIceServer(urls=${urls.size}, <redacted>)"
}

class TurnCredentialsProvider(
    baseUrl: String,
    private val originHeader: String? = null,
    hostHeader: String? = null,
    private val bearerToken: String? = null,
    proxy: ProxyConfig? = null,
    private val renewBeforeMs: Long = 60_000L,
) {
    private val baseUrlNorm = baseUrl.trimEnd('/')
    private val client = buildOkHttpClient(proxy, hostHeader)
        .newBuilder()
        .callTimeout(TURN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .readTimeout(TURN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        .build()
    private val mutex = Mutex()
    private var cached: List<TurnIceServer> = emptyList()
    private var expiresAtMs: Long = 0L

    init {
        if (isOnionUrl(baseUrlNorm) && proxy == null) {
            throw Ap2pException(".onion turn-credentials endpoint requires a proxy")
        }
    }

    suspend fun servers(): List<TurnIceServer> = mutex.withLock {
        val now = System.currentTimeMillis()
        if (cached.isNotEmpty() && (expiresAtMs - now) > maxOf(0L, renewBeforeMs)) {
            return cached.toList()
        }
        val fetched = withContext(Dispatchers.IO) {
            val url = "$baseUrlNorm/turn-credentials".toHttpUrl()
            val rb = Request.Builder().url(url).get()
            if (!originHeader.isNullOrEmpty()) rb.header("Origin", originHeader)
            if (!bearerToken.isNullOrEmpty()) rb.header("Authorization", "Bearer $bearerToken")
            client.newCall(rb.build()).execute().use { resp ->
                if (!resp.isSuccessful) throw Ap2pException("turn-credentials returned HTTP ${resp.code}")
                val body = resp.body ?: throw Ap2pException("empty turn-credentials response")
                val out = ByteArrayOutputStream()
                val buf = ByteArray(8_192)
                body.byteStream().use { inp ->
                    var total = 0
                    while (true) {
                        val n = inp.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > TURN_MAX_BODY_BYTES) {
                            throw Ap2pException("turn-credentials response exceeded 64 KiB")
                        }
                        out.write(buf, 0, n)
                    }
                }
                val top = runCatching {
                    ap2pGson.fromJson(out.toString(Charsets.UTF_8), JsonObject::class.java)
                }.getOrNull() ?: throw Ap2pException("invalid turn-credentials JSON")
                val inner = top.get("credentials")?.takeIf { it.isJsonObject }?.asJsonObject ?: top
                val urlsEl = inner.get("urls") ?: throw Ap2pException("missing urls in turn-credentials")
                val rawUrls = when {
                    urlsEl.isJsonPrimitive && urlsEl.asJsonPrimitive.isString -> listOf(urlsEl.asString)
                    urlsEl.isJsonArray -> urlsEl.asJsonArray.mapNotNull {
                        if (it.isJsonPrimitive && it.asJsonPrimitive.isString) it.asString else null
                    }
                    else -> throw Ap2pException("invalid urls in turn-credentials")
                }
                val urls = rawUrls.filter {
                    val l = it.lowercase()
                    l.startsWith("turn:") || l.startsWith("turns:")
                }
                if (urls.isEmpty()) throw Ap2pException("no valid turn:/turns: URLs in turn-credentials")
                val user = inner.get("username")?.takeIf { !it.isJsonNull }?.asString ?: ""
                val cred = inner.get("credential")?.takeIf { !it.isJsonNull }?.asString ?: ""
                if (user.isEmpty() || cred.isEmpty()) {
                    throw Ap2pException("empty TURN username or credential in turn-credentials")
                }
                val rawTtl = inner.get("ttl")?.takeIf { !it.isJsonNull }?.asDouble ?: 3600.0
                val ttl = if (rawTtl.isFinite()) rawTtl.coerceIn(60.0, 86_400.0) else 3600.0
                listOf(TurnIceServer(urls, user, cred)) to (ttl * 1000.0).toLong()
            }
        }
        cached = fetched.first
        expiresAtMs = System.currentTimeMillis() + fetched.second
        cached.toList()
    }

    fun currentServers(): List<TurnIceServer> = cached.toList()

    override fun toString(): String = "TurnCredentialsProvider(baseUrl=$baseUrlNorm, <redacted>)"
}
