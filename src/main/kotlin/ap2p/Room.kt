package ap2p

import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import uniffi.ap2p_ffi.FfiRoomEngine
import java.io.Closeable
import java.net.URI
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

private const val MAX_ROSTER_PEERS = 4096
private const val MAX_WS_MESSAGE_BYTES = 1024 * 1024
private const val MAX_DATA_EVENTS = 512
private const val MAX_RTC_QUEUE = 512
private const val MULTI_CONNECT_SETTLE_MS = 250L

internal fun isOnionUrl(raw: String): Boolean = try {
    val h = URI(raw).host?.trimEnd('.')?.lowercase() ?: ""
    h.endsWith(".onion")
} catch (_: Exception) {
    raw.lowercase().contains(".onion")
}

data class RoomEndpoint(
    val wsUrl: String,
    val hostHeader: String? = null,
    val originHeader: String? = null,
    val proxy: ProxyConfig? = null,
)

data class IceCandidatePayload(
    val candidate: String,
    val sdpMid: String? = null,
    val sdpMLineIndex: UInt? = null,
)

class RtcCallbacks(
    val onLocalOffer: (String) -> Unit,
    val onLocalAnswer: (String) -> Unit,
    val onLocalIceCandidate: (IceCandidatePayload?) -> Unit,
    val onDcOpen: () -> Unit,
    val onDcClosed: () -> Unit,
    val onDcText: (String) -> Unit,
    val onDcBinary: (ByteArray) -> Unit,
)

interface RtcPeerAdapter {
    fun createOffer()
    fun createAnswer(remoteSdp: String)
    fun setRemoteAnswer(remoteSdp: String)
    fun addIceCandidate(candidate: IceCandidatePayload?)
    fun sendText(text: String)
    fun sendBinary(data: ByteArray)
    fun close()
}

typealias RtcFactory = (
    peerId: String,
    channelLabel: String,
    relayOnly: Boolean,
    iceRestart: Boolean,
    callbacks: RtcCallbacks,
) -> RtcPeerAdapter

sealed class RoomEvent {
    data class PeerVerified(
        val peerId: String,
        val identity: Fingerprint?,
        val delegation: PeerDelegationInfo? = null,
    ) : RoomEvent() {
        override fun toString(): String = "PeerVerified(peerId=$peerId, identity=<redacted>)"
    }
    data class IdentityRevoked(val root: Fingerprint, val tombstoneJson: String) : RoomEvent() {
        override fun toString(): String = "IdentityRevoked(root=<redacted>, tombstone=<redacted>)"
    }
    data class SelfDelegationInvalid(val reason: String) : RoomEvent()
    data class PeerLeft(val peerId: String) : RoomEvent()
    data class Message(val from: String, val payload: JsonElement) : RoomEvent() {
        override fun toString(): String = "Message(from=$from, payload=<redacted>)"
    }
    data class Binary(val from: String, val data: ByteArray) : RoomEvent() {
        override fun toString(): String = "Binary(from=$from, data=<redacted>)"
    }
    data class AssemblyDropped(val from: String, val id: String, val reason: String) : RoomEvent()
    data class DirectPolicyChanged(val peerId: String, val allowDirect: Boolean) : RoomEvent()
    data class MediaEpochChanged(
        val peerId: String,
        val epoch: String,
        val gen: ULong,
        val purgePrior: Boolean,
    ) : RoomEvent()
    data class MediaSignal(val from: String, val payload: JsonElement) : RoomEvent() {
        override fun toString(): String = "MediaSignal(from=$from, payload=<redacted>)"
    }
    data class EventsDropped(val count: Int) : RoomEvent()
    data object WsClosed : RoomEvent()
}

enum class CoverSchedule(val wire: String) {
    STEADY("steady"),
    POISSON("poisson"),
}

data class CoverTrafficConfig(
    val enabled: Boolean? = null,
    val schedule: CoverSchedule? = null,
    val intervalMs: Long? = null,
    val jitterMs: Long? = null,
    val minPadBytes: Int? = null,
    val maxPadBytes: Int? = null,
    val maxBytesPerSec: Int? = null,
    val suppressWhenActive: Boolean? = null,
    val shapeRealTraffic: Boolean? = null,
) {
    internal fun toJsonObject(): JsonObject = JsonObject().apply {
        enabled?.let { addProperty("enabled", it) }
        schedule?.let { addProperty("schedule", it.wire) }
        intervalMs?.let { addProperty("interval_ms", it) }
        jitterMs?.let { addProperty("jitter_ms", it) }
        minPadBytes?.let { addProperty("min_pad_bytes", it) }
        maxPadBytes?.let { addProperty("max_pad_bytes", it) }
        maxBytesPerSec?.let { addProperty("max_bytes_per_sec", it) }
        suppressWhenActive?.let { addProperty("suppress_when_active", it) }
        shapeRealTraffic?.let { addProperty("shape_real_traffic", it) }
    }
}

data class RoomOptions(
    val wsUrl: String = "",
    val endpoints: List<RoomEndpoint> = emptyList(),
    val config: NamespaceConfig,
    val secret: RoomSecret,
    val peerId: String? = null,
    val identity: HybridIdentity? = null,
    val ipPrivacy: IpPrivacyMode = IpPrivacyMode.TRUSTED_DIRECT,
    val hasTurnServers: Boolean = false,
    val limitsJson: String? = null,
    val coverTraffic: CoverTrafficConfig? = null,
    val hostHeader: String? = null,
    val originHeader: String? = null,
    val proxy: ProxyConfig? = null,
    val allowProxyWithRtc: Boolean = false,
    val revocations: RevocationStore? = null,
    val pinnedRoots: List<String> = emptyList(),
    val rtcFactory: RtcFactory? = null,
    val allowsDirect: (String, Fingerprint?) -> Boolean = { _, _ -> false },
) {
    fun resolveEndpoints(): List<RoomEndpoint> {
        val resolved = if (endpoints.isNotEmpty()) {
            val multi = endpoints.size > 1
            endpoints.map { ep ->
                RoomEndpoint(
                    wsUrl = ep.wsUrl,
                    hostHeader = if (multi) ep.hostHeader else (ep.hostHeader ?: hostHeader),
                    originHeader = ep.originHeader ?: originHeader,
                    proxy = ep.proxy ?: proxy,
                )
            }
        } else if (wsUrl.isNotEmpty()) {
            listOf(RoomEndpoint(wsUrl, hostHeader, originHeader, proxy))
        } else {
            throw Ap2pException("at least one room endpoint is required")
        }
        val anyProxy = resolved.any { it.proxy != null }
        for (ep in resolved) {
            if (ep.wsUrl.isBlank()) {
                throw Ap2pException("room endpoint wsUrl must not be empty")
            }
            if (isOnionUrl(ep.wsUrl) && ep.proxy == null) {
                throw Ap2pException(".onion room endpoint requires a proxy")
            }
            if (anyProxy && ep.proxy == null) {
                throw Ap2pException("cannot mix proxied and direct room endpoints")
            }
        }
        return resolved
    }
}

/**
 * Single FIFO event queue preserving arrival order across data and state events.
 * Caps data events at maxData (emitting EventsDropped markers) and state events at maxState
 * so unread channels remain strictly bounded.
 */
private class BoundedEventChannel(
    private val maxData: Int = MAX_DATA_EVENTS,
    private val maxState: Int = 4096,
) {
    private val lock = Any()
    private val queue = ArrayDeque<RoomEvent>()
    private var dataCount = 0
    private var stateCount = 0
    private var droppedCount = 0
    private var closed = false
    private val signal = Channel<Unit>(Channel.CONFLATED)

    private fun isData(event: RoomEvent): Boolean =
        event is RoomEvent.Message ||
            event is RoomEvent.Binary ||
            event is RoomEvent.AssemblyDropped ||
            event is RoomEvent.IdentityRevoked

    fun send(event: RoomEvent) {
        val data = isData(event)
        synchronized(lock) {
            if (closed) return
            if (data) {
                if (dataCount >= maxData) {
                    droppedCount++
                } else {
                    if (droppedCount > 0) {
                        queue.addLast(RoomEvent.EventsDropped(droppedCount))
                        droppedCount = 0
                    }
                    queue.addLast(event)
                    dataCount++
                }
            } else {
                if (droppedCount > 0) {
                    queue.addLast(RoomEvent.EventsDropped(droppedCount))
                    droppedCount = 0
                }
                if (stateCount >= maxState && queue.isNotEmpty()) {
                    val old = queue.removeFirst()
                    if (isData(old)) {
                        dataCount--
                        droppedCount++
                    } else if (old is RoomEvent.EventsDropped) {
                        droppedCount += old.count
                    } else {
                        stateCount--
                        droppedCount++
                    }
                }
                queue.addLast(event)
                stateCount++
            }
        }
        signal.trySend(Unit)
    }

    fun close() {
        synchronized(lock) {
            closed = true
        }
        signal.close()
    }

    private fun popLocked(): RoomEvent? {
        if (queue.isNotEmpty()) {
            val ev = queue.removeFirst()
            if (isData(ev)) dataCount-- else if (ev !is RoomEvent.EventsDropped) stateCount--
            return ev
        }
        if (droppedCount > 0) {
            val c = droppedCount
            droppedCount = 0
            return RoomEvent.EventsDropped(c)
        }
        return null
    }

    suspend fun receiveCatchingOrNull(): RoomEvent? {
        while (true) {
            synchronized(lock) {
                popLocked()?.let { return it }
                if (closed) return null
            }
            val r = signal.receiveCatching()
            if (r.isClosed) {
                synchronized(lock) {
                    return popLocked()
                }
            }
        }
    }
}

class Room private constructor(
    private val engine: FfiRoomEngine,
    private val options: RoomOptions,
    totalEndpoints: Int,
) : Closeable {
    val roomId: String = wrapFfi { engine.roomId() }
    val peerId: String = wrapFfi { engine.selfPeerId() }
    val pubsubTopic: String = wrapFfi { engine.pubsubTopic() }
    private val tickMs: Long = wrapFfi { engine.recommendedTickMs() }.toLong().coerceAtLeast(50L)

    private val boundedEvents = BoundedEventChannel()
    private val eventChannelCreated = AtomicBoolean(false)
    private val lazyEventChannel: Channel<RoomEvent> by lazy {
        eventChannelCreated.set(true)
        val ch = Channel<RoomEvent>(MAX_DATA_EVENTS, onBufferOverflow = BufferOverflow.SUSPEND)
        if (closed.get()) {
            ch.close()
        } else {
            scope.launch {
                while (true) {
                    val ev = boundedEvents.receiveCatchingOrNull() ?: break
                    ch.send(ev)
                }
                ch.close()
            }
        }
        ch
    }
    val events: ReceiveChannel<RoomEvent> get() = lazyEventChannel
    val eventsFlow: Flow<RoomEvent> get() = flow {
        while (true) {
            val ev = boundedEvents.receiveCatchingOrNull() ?: break
            emit(ev)
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val rtcQueue = Channel<JsonObject>(MAX_RTC_QUEUE, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    private val feedLock = Any()
    private val rosterLock = Any()
    private val endpointRosters = mutableMapOf<Int, MutableList<String>>()
    private val openSockets = ConcurrentHashMap<Int, WebSocket>()
    private val okHttpClients = ConcurrentHashMap<Int, okhttp3.OkHttpClient>()
    private val pendingInitial = AtomicInteger(totalEndpoints)
    private val peers = ConcurrentHashMap<String, RtcPeerAdapter>()
    private val closed = AtomicBoolean(false)
    private val wsClosedEmitted = AtomicBoolean(false)
    @Volatile
    private var lastRevGen: ULong = 0uL
    @Volatile
    private var cachedRevocationsJson: String? = null

    companion object {
        suspend fun connect(options: RoomOptions): Room {
            val resolved = options.resolveEndpoints()
            if (resolved.any { it.proxy != null } && options.ipPrivacy != IpPrivacyMode.WS_ONLY && !options.allowProxyWithRtc) {
                throw Ap2pException("proxy requires IpPrivacyMode.WS_ONLY unless allowProxyWithRtc=true")
            }
            val pid = options.peerId ?: generatePeerId()
            val nowMs = System.currentTimeMillis().toULong()
            val mergedLimitsJson = if (options.coverTraffic != null) {
                val root = if (!options.limitsJson.isNullOrBlank()) {
                    val elem = try {
                        ap2pGson.fromJson(options.limitsJson, JsonElement::class.java)
                    } catch (e: Exception) {
                        throw Ap2pException("invalid limitsJson: ${e.message}", e)
                    }
                    if (elem == null || !elem.isJsonObject) {
                        throw Ap2pException("limitsJson must be a JSON object")
                    }
                    elem.asJsonObject
                } else {
                    JsonObject()
                }
                val existingElem = root.get("cover_traffic")
                val existing = if (existingElem != null && existingElem.isJsonObject) {
                    existingElem.asJsonObject
                } else {
                    JsonObject()
                }
                val ct = options.coverTraffic.toJsonObject()
                for ((k, v) in ct.entrySet()) {
                    existing.add(k, v)
                }
                if (!existing.has("enabled")) {
                    existing.addProperty("enabled", true)
                }
                root.add("cover_traffic", existing)
                ap2pGson.toJson(root)
            } else {
                options.limitsJson
            }
            val engine = wrapFfi {
                FfiRoomEngine(
                    options.config.raw,
                    options.secret.raw,
                    pid,
                    options.identity?.raw,
                    options.ipPrivacy.wire,
                    options.hasTurnServers,
                    mergedLimitsJson,
                    nowMs,
                )
            }
            var initRevGen: ULong = 0uL
            if (options.revocations != null) {
                for (rootHex in options.pinnedRoots) {
                    options.revocations.pinRoot(rootHex)
                }
                val localDel = options.identity?.delegationJson()
                if (options.identity != null) {
                    runCatching { options.revocations.observeRoot(options.identity.effectiveFingerprint().hex) }
                }
                if (localDel != null && options.revocations.isCertRevokedJson(options.config, localDel)) {
                    engine.dispose()
                    throw Ap2pException("local delegated identity is revoked")
                }
                try {
                    wrapFfi { engine.importRevocationsStoreJson(nowMs, options.revocations.raw) }
                    if (options.identity != null) {
                        runCatching { engine.exportRevocationsInto(options.revocations.raw) }
                    }
                    initRevGen = options.revocations.generation()
                } catch (t: Throwable) {
                    engine.dispose()
                    throw t
                }
            }
            for (rootHex in options.pinnedRoots) {
                try {
                    wrapFfi { engine.pinRoot(rootHex) }
                } catch (t: Throwable) {
                    engine.dispose()
                    throw t
                }
            }
            val room = Room(engine, options, resolved.size)
            room.lastRevGen = initRevGen
            val allWs = ConcurrentHashMap<Int, WebSocket>()
            val ready = CompletableDeferred<Unit>()
            val lock = Any()
            var settled = 0
            var lastErr: Throwable? = null
            var settleJob: Job? = null

            fun finishOk() {
                synchronized(lock) {
                    settleJob?.cancel()
                    settleJob = null
                }
                ready.complete(Unit)
            }

            fun finishErr(err: Throwable) {
                synchronized(lock) {
                    settleJob?.cancel()
                    settleJob = null
                }
                ready.completeExceptionally(err)
            }

            try {
                val roomId = room.roomId
                resolved.forEachIndexed { idx, ep ->
                    val client = buildOkHttpClient(ep.proxy, ep.hostHeader)
                    room.okHttpClients[idx] = client
                    val reqBuilder = Request.Builder().url(ep.wsUrl)
                    if (!ep.originHeader.isNullOrBlank()) {
                        reqBuilder.header("Origin", ep.originHeader)
                    }
                    val opened = AtomicBoolean(false)
                    val listener = object : WebSocketListener() {
                        override fun onOpen(webSocket: WebSocket, response: Response) {
                            opened.set(true)
                            room.pendingInitial.updateAndGet { maxOf(0, it - 1) }
                            if (room.closed.get()) {
                                webSocket.close(1000, "closed")
                                return
                            }
                            val join = JsonObject().apply {
                                addProperty("t", "join")
                                addProperty("room", roomId)
                                addProperty("peer", pid)
                            }
                            if (!webSocket.send(ap2pGson.toJson(join))) {
                                webSocket.cancel()
                                val err = Ap2pException("WebSocket join send failed")
                                synchronized(lock) {
                                    settled++
                                    lastErr = err
                                    if (!ready.isCompleted) {
                                        if (settled == resolved.size) {
                                            if (room.openSockets.isNotEmpty()) {
                                                settleJob?.cancel()
                                                settleJob = null
                                                ready.complete(Unit)
                                            } else {
                                                settleJob?.cancel()
                                                settleJob = null
                                                ready.completeExceptionally(lastErr ?: err)
                                            }
                                        }
                                    } else if (room.openSockets.isEmpty() && room.pendingInitial.get() == 0) {
                                        room.emitWsClosedOnce()
                                    }
                                }
                                return
                            }
                            room.openSockets[idx] = webSocket
                            synchronized(lock) {
                                settled++
                                if (!ready.isCompleted) {
                                    if (settled == resolved.size) {
                                        settleJob?.cancel()
                                        settleJob = null
                                        ready.complete(Unit)
                                    } else if (resolved.size > 1 && settleJob == null) {
                                        settleJob = room.scope.launch {
                                            delay(MULTI_CONNECT_SETTLE_MS)
                                            finishOk()
                                        }
                                    }
                                }
                            }
                        }

                        override fun onMessage(webSocket: WebSocket, text: String) {
                            if (text.toByteArray(Charsets.UTF_8).size > MAX_WS_MESSAGE_BYTES) {
                                webSocket.close(1009, "message too big")
                                room.handleEndpointClosed(idx)
                                return
                            }
                            room.handleWsText(idx, text)
                        }

                        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                            room.handleEndpointClosed(idx)
                        }

                        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                            if (!opened.get()) {
                                room.pendingInitial.updateAndGet { maxOf(0, it - 1) }
                                val err = Ap2pException("WebSocket connect failed: ${t.message}", t)
                                synchronized(lock) {
                                    settled++
                                    lastErr = err
                                    if (!ready.isCompleted) {
                                        if (settled == resolved.size) {
                                            if (room.openSockets.isNotEmpty()) {
                                                settleJob?.cancel()
                                                settleJob = null
                                                ready.complete(Unit)
                                            } else {
                                                settleJob?.cancel()
                                                settleJob = null
                                                ready.completeExceptionally(lastErr ?: err)
                                            }
                                        }
                                    } else if (room.openSockets.isEmpty() && room.pendingInitial.get() == 0 && !room.closed.get()) {
                                        room.emitWsClosedOnce()
                                    }
                                }
                            } else {
                                room.handleEndpointClosed(idx)
                            }
                        }
                    }
                    allWs[idx] = client.newWebSocket(reqBuilder.build(), listener)
                }
                ready.await()
                room.startLoops()
                return room
            } catch (t: Throwable) {
                allWs.values.forEach { runCatching { it.cancel() } }
                runCatching { room.close() }
                throw t
            }
        }
    }

    private fun emitWsClosedOnce() {
        if (!closed.get() && wsClosedEmitted.compareAndSet(false, true)) {
            emitEvent(RoomEvent.WsClosed)
        }
    }

    private fun unionRosterLocked(): List<String> {
        val keys = endpointRosters.keys.sorted()
        val maxLen = endpointRosters.values.maxOfOrNull { it.size } ?: 0
        val seen = HashSet<String>()
        seen.add(peerId)
        val out = mutableListOf<String>()
        for (pos in 0 until maxLen) {
            for (idx in keys) {
                val list = endpointRosters[idx] ?: continue
                if (pos >= list.size) continue
                val p = list[pos]
                if (isValidPeerId(p) && seen.add(p)) {
                    out.add(p)
                    if (out.size >= MAX_ROSTER_PEERS) return out
                }
            }
        }
        return out
    }

    private fun handleEndpointClosed(idx: Int) {
        if (closed.get()) return
        openSockets.remove(idx)?.let { runCatching { it.cancel() } }
        val hadRoster = synchronized(rosterLock) {
            endpointRosters.remove(idx) != null
        }
        if (hadRoster) {
            syncRoster()
        }
        if (openSockets.isEmpty() && pendingInitial.get() == 0) {
            emitWsClosedOnce()
        }
    }

    private fun emitEvent(event: RoomEvent) {
        boundedEvents.send(event)
    }

    private fun startLoops() {
        scope.launch {
            for (item in rtcQueue) {
                if (closed.get()) break
                feed(item)
            }
        }
        scope.launch {
            var lastPingNs = System.nanoTime()
            while (!closed.get()) {
                delay(tickMs)
                if (closed.get()) break
                val rev = options.revocations
                if (rev != null) {
                    runCatching {
                        val gen = rev.generation()
                        if (gen != lastRevGen) {
                            val deferred = mutableListOf<() -> Unit>()
                            synchronized(feedLock) {
                                if (!closed.get()) {
                                    val cmdsStr = wrapFfi { engine.syncFromRevocationsJson(System.currentTimeMillis().toULong(), rev.raw) }
                                    lastRevGen = gen
                                    dispatchCmdsLocked(ap2pGson.fromJson(cmdsStr, JsonArray::class.java), deferred)
                                }
                            }
                            deferred.forEach { fn -> runCatching { fn() } }
                        }
                    }
                }
                feed(JsonObject().apply { addProperty("type", "timer_tick") })
                val nowNs = System.nanoTime()
                if (nowNs - lastPingNs >= 20_000_000_000L) {
                    lastPingNs = nowNs
                    val dead = mutableListOf<Int>()
                    for ((idx, ws) in openSockets.entries) {
                        if (!ws.send("""{"t":"ping"}""")) {
                            dead.add(idx)
                        }
                    }
                    dead.forEach { handleEndpointClosed(it) }
                }
            }
        }
    }

    private fun handleWsText(idx: Int, raw: String) {
        if (closed.get()) return
        val msg = try { ap2pGson.fromJson(raw, JsonObject::class.java) } catch (_: Exception) { return }
        when (msg.get("t")?.asString) {
            "peers" -> {
                val arr = msg.getAsJsonArray("peers") ?: JsonArray()
                synchronized(rosterLock) {
                    val list = mutableListOf<String>()
                    arr.forEach {
                        if (it.isJsonPrimitive && it.asJsonPrimitive.isString && list.size < MAX_ROSTER_PEERS) {
                            val p = it.asString
                            if (p != peerId && isValidPeerId(p)) {
                                list.add(p)
                            }
                        }
                    }
                    endpointRosters[idx] = list
                }
                syncRoster()
            }
            "peer-joined" -> {
                val p = msg.get("peer")?.asString ?: return
                if (p == peerId || !isValidPeerId(p)) return
                synchronized(rosterLock) {
                    val list = endpointRosters.getOrPut(idx) { mutableListOf() }
                    if (!list.contains(p) && list.size < MAX_ROSTER_PEERS) list.add(p)
                }
                syncRoster()
            }
            "peer-left" -> {
                val p = msg.get("peer")?.asString ?: return
                synchronized(rosterLock) {
                    endpointRosters[idx]?.remove(p)
                }
                syncRoster()
            }
            "signal" -> {
                val from = msg.get("from")?.asString ?: return
                val plEl = msg.get("payload") ?: return
                val plStr = if (plEl.isJsonPrimitive && plEl.asJsonPrimitive.isString) plEl.asString else ap2pGson.toJson(plEl)
                feed(JsonObject().apply {
                    addProperty("type", "ws_signal")
                    addProperty("from", from)
                    addProperty("payload", plStr)
                })
            }
        }
    }

    private fun scheduleFeed(obj: JsonObject) {
        if (!closed.get()) {
            rtcQueue.trySend(obj)
        }
    }

    private fun syncRoster() {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            if (closed.get()) return
            val snap = synchronized(rosterLock) { unionRosterLocked() }
            feedLocked(
                JsonObject().apply {
                    addProperty("type", "roster_update")
                    add("peers", ap2pGson.toJsonTree(snap))
                },
                deferred,
            )
        }
        deferred.forEach { fn -> runCatching { fn() } }
    }

    private fun feed(input: JsonObject) {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            feedLocked(input, deferred)
        }
        deferred.forEach { fn -> runCatching { fn() } }
    }

    private fun feedChecked(input: JsonObject) {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            if (closed.get()) throw Ap2pException("room closed")
            val nowMs = System.currentTimeMillis().toULong()
            val cmdsStr = wrapFfi { engine.handleInputJson(nowMs, ap2pGson.toJson(input)) }
            dispatchCmdsLocked(ap2pGson.fromJson(cmdsStr, JsonArray::class.java), deferred)
        }
        deferred.forEach { fn -> runCatching { fn() } }
    }

    private fun feedLocked(input: JsonObject, deferred: MutableList<() -> Unit>) {
        if (closed.get()) return
        val nowMs = System.currentTimeMillis().toULong()
        val cmdsStr = try {
            wrapFfi { engine.handleInputJson(nowMs, ap2pGson.toJson(input)) }
        } catch (_: Ap2pException) {
            return
        }
        dispatchCmdsLocked(ap2pGson.fromJson(cmdsStr, JsonArray::class.java), deferred)
    }

    private fun dispatchCmdsLocked(cmds: JsonArray, deferred: MutableList<() -> Unit>) {
        val promote = mutableListOf<String>()

        for (el in cmds) {
            val c = el.asJsonObject
            when (c.get("type").asString) {
                "send_ws_signal" -> {
                    val to = c.get("to").asString
                    val plStr = c.get("payload").asString
                    val pv: JsonElement = try { ap2pGson.fromJson(plStr, JsonElement::class.java) } catch (_: Exception) {
                        ap2pGson.toJsonTree(plStr)
                    }
                    val frameStr = ap2pGson.toJson(JsonObject().apply {
                        addProperty("t", "signal")
                        addProperty("to", to)
                        add("payload", pv)
                    })
                    val sockets = openSockets.entries.map { it.key to it.value }
                    val dead = mutableListOf<Int>()
                    for ((idx, ws) in sockets) {
                        if (!ws.send(frameStr)) {
                            dead.add(idx)
                        }
                    }
                    dead.forEach { i -> deferred.add { handleEndpointClosed(i) } }
                }
                "send_dc_text" -> {
                    val a = peers[c.get("to").asString]
                    if (a != null) {
                        val txt = c.get("text").asString
                        deferred.add { a.sendText(txt) }
                    }
                }
                "send_dc_binary" -> {
                    val a = peers[c.get("to").asString]
                    if (a != null) {
                        val data = Base64.getDecoder().decode(c.get("data_b64").asString)
                        deferred.add { a.sendBinary(data) }
                    }
                }
                "create_peer_connection" -> {
                    val factory = options.rtcFactory ?: continue
                    val remote = c.get("peer_id").asString
                    val label = c.get("channel_label").asString
                    val relayOnly = c.get("relay_only").asBoolean
                    val iceRestart = c.get("ice_restart").asBoolean
                    val cbs = RtcCallbacks(
                        onLocalOffer = { sdp ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_offer")
                                addProperty("peer_id", remote)
                                addProperty("sdp", sdp)
                            })
                        },
                        onLocalAnswer = { sdp ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_answer")
                                addProperty("peer_id", remote)
                                addProperty("sdp", sdp)
                            })
                        },
                        onLocalIceCandidate = { cand ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_ice_candidate")
                                addProperty("peer_id", remote)
                                if (cand != null) {
                                    addProperty("candidate", cand.candidate)
                                    cand.sdpMid?.let { addProperty("sdp_mid", it) }
                                    cand.sdpMLineIndex?.let { addProperty("sdp_mline_index", it.toLong()) }
                                } else {
                                    add("candidate", JsonNull.INSTANCE)
                                }
                            })
                        },
                        onDcOpen = {
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_open")
                                addProperty("peer_id", remote)
                            })
                        },
                        onDcClosed = {
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_closed")
                                addProperty("peer_id", remote)
                            })
                        },
                        onDcText = { text ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_text")
                                addProperty("from", remote)
                                addProperty("text", text)
                            })
                        },
                        onDcBinary = { data ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_binary")
                                addProperty("from", remote)
                                addProperty("data_b64", Base64.getEncoder().encodeToString(data))
                            })
                        },
                    )
                    peers[remote] = factory(remote, label, relayOnly, iceRestart, cbs)
                }
                "create_offer" -> {
                    val a = peers[c.get("peer_id").asString]
                    if (a != null) deferred.add { a.createOffer() }
                }
                "create_answer" -> {
                    val a = peers[c.get("peer_id").asString]
                    if (a != null) {
                        val sdp = c.get("remote_sdp").asString
                        deferred.add { a.createAnswer(sdp) }
                    }
                }
                "set_remote_answer" -> {
                    val a = peers[c.get("peer_id").asString]
                    if (a != null) {
                        val sdp = c.get("remote_sdp").asString
                        deferred.add { a.setRemoteAnswer(sdp) }
                    }
                }
                "add_ice_candidate" -> {
                    val a = peers[c.get("peer_id").asString]
                    if (a != null) {
                        val candEl = c.get("candidate")
                        val cand = if (candEl != null && !candEl.isJsonNull) {
                            IceCandidatePayload(
                                candidate = candEl.asString,
                                sdpMid = c.get("sdp_mid")?.takeIf { !it.isJsonNull }?.asString,
                                sdpMLineIndex = c.get("sdp_mline_index")?.takeIf { !it.isJsonNull }?.asInt?.toUInt(),
                            )
                        } else null
                        deferred.add { a.addIceCandidate(cand) }
                    }
                }
                "close_peer_connection" -> {
                    val a = peers.remove(c.get("peer_id").asString)
                    if (a != null) deferred.add { a.close() }
                }
                "emit_peer_verified" -> {
                    val remote = c.get("peer_id").asString
                    val idEl = c.get("identity")
                    val fp = if (idEl != null && idEl.isJsonObject) {
                        val o = idEl.asJsonObject
                        Fingerprint(o.get("hex").asString, o.get("emoji").asString)
                    } else null
                    val delEl = c.get("delegation")
                    val delInfo = if (delEl != null && delEl.isJsonObject) {
                        runCatching { PeerDelegationInfo.fromJson(delEl.asJsonObject) }.getOrNull()
                    } else null
                    val rev = options.revocations
                    if (fp != null && rev != null) {
                        runCatching {
                            engine.exportRevocationsInto(rev.raw)
                        }
                    }
                    emitEvent(RoomEvent.PeerVerified(remote, fp, delInfo))
                    if (runCatching { options.allowsDirect(remote, fp) }.getOrDefault(false)) {
                        promote.add(remote)
                    }
                }
                "emit_identity_revoked" -> {
                    val rootEl = c.get("root")
                    val tombEl = c.get("tombstone")
                    val rev = options.revocations
                    if (rev != null) {
                        runCatching {
                            engine.exportRevocationsInto(rev.raw)
                        }
                    }
                    if (rootEl != null && rootEl.isJsonObject && tombEl != null && tombEl.isJsonObject) {
                        val r = rootEl.asJsonObject
                        emitEvent(
                            RoomEvent.IdentityRevoked(
                                Fingerprint(r.get("hex").asString, r.get("emoji").asString),
                                ap2pGson.toJson(tombEl),
                            )
                        )
                    }
                }
                "emit_self_delegation_invalid" -> {
                    emitEvent(RoomEvent.SelfDelegationInvalid(c.get("reason")?.asString ?: "invalid"))
                }
                "emit_peer_left" -> emitEvent(RoomEvent.PeerLeft(c.get("peer_id").asString))
                "emit_message" -> emitEvent(RoomEvent.Message(c.get("from").asString, c.get("payload")))
                "emit_binary" -> emitEvent(
                    RoomEvent.Binary(c.get("from").asString, Base64.getDecoder().decode(c.get("data_b64").asString))
                )
                "emit_assembly_dropped" -> emitEvent(
                    RoomEvent.AssemblyDropped(c.get("from").asString, c.get("id").asString, c.get("reason").asString)
                )
                "emit_direct_policy_changed" -> emitEvent(
                    RoomEvent.DirectPolicyChanged(c.get("peer_id").asString, c.get("allow_direct").asBoolean)
                )
                "emit_media_epoch_changed" -> emitEvent(
                    RoomEvent.MediaEpochChanged(
                        c.get("peer_id").asString,
                        c.get("epoch").asString,
                        c.get("gen").asLong.toULong(),
                        c.get("purge_prior").asBoolean,
                    )
                )
                "emit_media_signal" -> emitEvent(
                    RoomEvent.MediaSignal(c.get("from").asString, c.get("payload"))
                )
            }
        }
        promote.forEach { target ->
            feedLocked(
                JsonObject().apply {
                    addProperty("type", "set_peer_direct_trust")
                    addProperty("peer_id", target)
                    addProperty("trusted", true)
                },
                deferred,
            )
        }
    }

    fun selfDelegationUsable(): Boolean =
        if (closed.get()) false else wrapFfi { engine.selfDelegationUsable(System.currentTimeMillis().toULong()) }

    fun sendJson(payload: Any) {
        if (!selfDelegationUsable()) {
            feed(JsonObject().apply {
                addProperty("type", "send_json")
                add("payload", ap2pGson.toJsonTree(payload))
            })
            throw Ap2pException("local delegated identity expired or revoked")
        }
        feed(JsonObject().apply {
            addProperty("type", "send_json")
            add("payload", ap2pGson.toJsonTree(payload))
        })
    }

    fun sendBinary(data: ByteArray) {
        if (!selfDelegationUsable()) {
            feed(JsonObject().apply {
                addProperty("type", "send_binary")
                addProperty("data_b64", Base64.getEncoder().encodeToString(data))
            })
            throw Ap2pException("local delegated identity expired or revoked")
        }
        feed(JsonObject().apply {
            addProperty("type", "send_binary")
            addProperty("data_b64", Base64.getEncoder().encodeToString(data))
        })
    }

    fun setPeerDirectTrust(peerId: String, trusted: Boolean) {
        feed(JsonObject().apply {
            addProperty("type", "set_peer_direct_trust")
            addProperty("peer_id", peerId)
            addProperty("trusted", trusted)
        })
    }

    fun sendRevocationJson(tombstoneJson: String) {
        feedChecked(JsonObject().apply {
            addProperty("type", "send_revocation")
            add("tombstone", ap2pGson.fromJson(tombstoneJson, JsonObject::class.java))
        })
    }

    fun ingestRevocationJson(tombstoneJson: String) {
        feedChecked(JsonObject().apply {
            addProperty("type", "ingest_revocation")
            add("tombstone", ap2pGson.fromJson(tombstoneJson, JsonObject::class.java))
        })
    }

    fun pinRoot(rootFpHex: String) {
        if (closed.get()) throw Ap2pException("room closed")
        wrapFfi { engine.pinRoot(rootFpHex) }
        val rev = options.revocations
        if (rev != null) {
            runCatching {
                rev.pinRoot(rootFpHex)
            }
        }
    }

    fun peerDelegation(peerId: String): PeerDelegationInfo? {
        val raw = wrapFfi { engine.peerDelegationJson(peerId) } ?: return null
        return PeerDelegationInfo.fromJson(ap2pGson.fromJson(raw, JsonObject::class.java))
    }

    fun revocationsJson(): String {
        if (closed.get()) {
            return cachedRevocationsJson ?: throw Ap2pException("room closed")
        }
        return wrapFfi { engine.revocationsJson() }
    }

    fun verifiedPeers(): List<String> =
        ap2pGson.fromJson(wrapFfi { engine.verifiedPeersJson() }, JsonArray::class.java).map { it.asString }

    fun peerAllowDirect(peerId: String): Boolean = wrapFfi { engine.peerAllowDirect(peerId) }

    fun enableMedia(enabled: Boolean = true) {
        feedChecked(JsonObject().apply {
            addProperty("type", "enable_media")
            addProperty("enabled", enabled)
        })
    }

    fun sendMediaSignal(to: String, payload: JsonElement) {
        feedChecked(JsonObject().apply {
            addProperty("type", "send_media_signal")
            addProperty("to", to)
            add("payload", payload)
        })
    }

    fun mediaEnabled(): Boolean = if (closed.get()) false else wrapFfi { engine.mediaEnabled() }

    fun rotateMediaEpoch() {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            if (closed.get()) throw Ap2pException("room closed")
            val raw = wrapFfi { engine.rotateMediaEpochJson(System.currentTimeMillis().toULong()) }
            dispatchCmdsLocked(ap2pGson.fromJson(raw, JsonArray::class.java), deferred)
        }
        deferred.forEach { fn -> runCatching { fn() } }
    }

    fun outboundMediaKey(): MediaEpochKey {
        if (closed.get()) throw Ap2pException("room closed")
        return MediaEpochKey(wrapFfi { engine.outboundMediaKey(System.currentTimeMillis().toULong()) })
    }

    fun inboundMediaKey(peerId: String): MediaEpochKey? {
        if (closed.get()) return null
        return wrapFfi { engine.inboundMediaKey(peerId, System.currentTimeMillis().toULong()) }
            ?.let { MediaEpochKey(it) }
    }

    fun peerMediaRtcPolicy(peerId: String): MediaRtcPolicy {
        if (closed.get()) return MediaRtcPolicy(allowed = false, relayOnly = true)
        val p = wrapFfi { engine.peerMediaRtcPolicy(peerId, System.currentTimeMillis().toULong()) }
        return MediaRtcPolicy(p.allowed, p.relayOnly)
    }

    fun peerSafetyNumber(peerId: String): List<String>? =
        if (closed.get()) null
        else wrapFfi { engine.peerSafetyNumber(peerId, System.currentTimeMillis().toULong()) }

    fun mediaSafetyNumber(): List<String>? =
        if (closed.get()) null
        else wrapFfi { engine.mediaSafetyNumber(System.currentTimeMillis().toULong()) }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            rtcQueue.close()
            scope.cancel()
            peers.values.forEach { runCatching { it.close() } }
            peers.clear()
            openSockets.values.forEach { ws -> runCatching { ws.send("""{"t":"leave"}""") } }
        } finally {
            openSockets.values.forEach { ws -> runCatching { ws.close(1000, "bye") } }
            openSockets.clear()
            okHttpClients.values.forEach { c ->
                runCatching {
                    c.dispatcher.executorService.shutdown()
                    c.connectionPool.evictAll()
                }
            }
            okHttpClients.clear()
            synchronized(rosterLock) { endpointRosters.clear() }
            runCatching { cachedRevocationsJson = engine.revocationsJson() }
            runCatching { engine.dispose() }
            runCatching { engine.close() }
            boundedEvents.close()
            if (eventChannelCreated.get()) {
                lazyEventChannel.close()
            }
        }
    }

    override fun toString(): String = "<redacted>"
}

class LoopbackRtcRegistry {
    val recorded = ConcurrentHashMap<String, Boolean>()

    fun factoryFor(owner: String): RtcFactory = { remote, _, relayOnly, _, _ ->
        recorded["$owner->$remote"] = relayOnly
        object : RtcPeerAdapter {
            override fun createOffer() {}
            override fun createAnswer(remoteSdp: String) {}
            override fun setRemoteAnswer(remoteSdp: String) {}
            override fun addIceCandidate(candidate: IceCandidatePayload?) {}
            override fun sendText(text: String) {}
            override fun sendBinary(data: ByteArray) {}
            override fun close() {}
        }
    }
}
