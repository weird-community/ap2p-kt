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
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.pow

private const val MAX_ROSTER_PEERS = 4096
private const val MAX_WS_MESSAGE_BYTES = 1024 * 1024
private const val MAX_DATA_EVENTS = 512
private const val MAX_RTC_QUEUE = 512
private const val MULTI_CONNECT_SETTLE_MS = 250L
private val FATAL_RELAY_ERROR_CODES = setOf(
    "room-full", "too-many-rooms", "origin-not-allowed",
    "invalid-room", "invalid-peer", "app-suspended",
)

internal fun isOnionUrl(raw: String): Boolean {
    val hostFromUri = runCatching { URI(raw).host }.getOrNull()
    val host = (hostFromUri ?: Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^@/?#]+@)?([^/?#:]+)").find(raw.trim())?.groupValues?.get(1) ?: "")
        .trimEnd('.')
        .lowercase()
    return host.endsWith(".onion") || (host.isEmpty() && raw.lowercase().contains(".onion"))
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
        val publicKeys: PeerPublicKeys? = null,
        val delegation: PeerDelegationInfo? = null,
    ) : RoomEvent() {
        override fun toString(): String = "PeerVerified(peerId=$peerId, identity=<redacted>)"
    }
    data class PeerTransportChanged(val peerId: String, val transport: PeerTransport) : RoomEvent()
    data class ConnectionStatusChanged(val status: RoomConnectionStatus) : RoomEvent()
    data class RelayError(val code: String, val message: String? = null, val endpointIndex: Int = 0) : RoomEvent()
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
    val autoReconnect: Boolean = true,
    val maxReconnectDelayMs: Long = 30_000L,
    val pingTimeoutMs: Long = 12_000L,
    val wakeProbeTimeoutMs: Long = 3_500L,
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
                var headEvicted = 0
                while ((stateCount >= maxState || queue.size >= maxData + maxState) && queue.isNotEmpty()) {
                    val old = queue.removeFirst()
                    if (isData(old)) {
                        dataCount--
                        headEvicted++
                    } else if (old is RoomEvent.EventsDropped) {
                        headEvicted += old.count
                    } else {
                        stateCount--
                        headEvicted++
                    }
                }
                if (headEvicted > 0) {
                    val front = queue.firstOrNull()
                    if (front is RoomEvent.EventsDropped) {
                        queue.removeFirst()
                        queue.addFirst(RoomEvent.EventsDropped(front.count + headEvicted))
                    } else {
                        queue.addFirst(RoomEvent.EventsDropped(headEvicted))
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
    private val outLock = Object()
    private val outQueue = ArrayDeque<() -> Unit>()
    private var outDraining = false
    private var outClosed = false
    private var outDrainerThread: Thread? = null

    private fun enqueueOutOps(ops: List<() -> Unit>) {
        if (ops.isEmpty()) return
        synchronized(outLock) {
            if (outClosed) return
            outQueue.addAll(ops)
        }
    }

    private fun drainOutOps(waitForDrainMs: Long = 0L) {
        val me = Thread.currentThread()
        val deadlineNs = if (waitForDrainMs > 0L) System.nanoTime() + waitForDrainMs * 1_000_000L else 0L
        synchronized(outLock) {
            if (outDraining && outDrainerThread === me) return
            if (waitForDrainMs <= 0L && Thread.holdsLock(feedLock)) return
            while (outDraining) {
                if (waitForDrainMs > 0L) {
                    val remMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                    if (remMs <= 0L) return
                    try {
                        outLock.wait(remMs)
                    } catch (_: InterruptedException) {
                        me.interrupt()
                        return
                    }
                } else {
                    if (closed.get()) return
                    try {
                        outLock.wait()
                    } catch (_: InterruptedException) {
                        me.interrupt()
                        return
                    }
                }
            }
            if (outQueue.isEmpty()) return
            outDraining = true
            outDrainerThread = me
        }
        try {
            while (true) {
                if (waitForDrainMs > 0L && System.nanoTime() >= deadlineNs) {
                    synchronized(outLock) {
                        outDraining = false
                        outDrainerThread = null
                        outLock.notifyAll()
                    }
                    return
                }
                val fn: () -> Unit = synchronized(outLock) {
                    if (outQueue.isEmpty()) {
                        outDraining = false
                        outDrainerThread = null
                        outLock.notifyAll()
                        return
                    }
                    outQueue.removeFirst()
                }
                runCatching { fn() }
            }
        } catch (t: Throwable) {
            synchronized(outLock) {
                outDraining = false
                outDrainerThread = null
                outLock.notifyAll()
            }
            throw t
        }
    }
    private val rosterLock = Any()
    private val socketInstallLock = Any()
    private val endpointRosters = mutableMapOf<Int, MutableList<String>>()
    private val openSockets = ConcurrentHashMap<Int, WebSocket>()
    private val pacedSockets = ConcurrentHashMap<Int, PacedWs>()
    private val socketOpenedAtNs = ConcurrentHashMap<Int, Long>()
    private val pingDeadlinesNs = ConcurrentHashMap<Int, PingProbeState>()

    private data class PingProgress(val pongMode: Boolean, val value: Long)

    private data class PingProbeState(
        val armedAtNs: Long,
        var deadlineNs: Long,
        val windowMs: Long,
        var baseline: PingProgress,
    )

    private class PacedWs(
        val raw: WebSocket,
        private val scope: CoroutineScope,
    ) {
        private val lock = Any()
        private var closed = false
        private var pendingClose = false
        private var closeCode = 1000
        private var closeReason = "bye"
        private var pongSupported = false
        private var pongGraceChecked = false
        private var wakePingWritten = false
        private var rlWaiting = false
        private var rlProbeSent = false
        private var rlJob: Job? = null
        private var flushing = false
        private var flushDirty = false
        private var graceJob: Job? = null
        private var totalEnqueuedData = 0L
        private var totalDataWritten = 0L
        private var ackedDataBytes = 0L
        private var lastPingTarget = 0L
        private var queuedDataBytes = 0L
        private val pendingPings = ArrayDeque<Pair<Long, Boolean>>()
        private val prioQ = ArrayDeque<Triple<String, Boolean, Boolean>>()
        private val dataQ = ArrayDeque<Pair<String, Long>>()
        private var drainJob: Job? = null
        private val paceStride = 32_768L
        private val windowMax = 65_536L

        private fun utf8Len(s: String): Long {
            for (i in s.indices) {
                if (s[i].code >= 0x80) return s.toByteArray(Charsets.UTF_8).size.toLong()
            }
            return s.length.toLong()
        }

        private fun pushPendingPingLocked(target: Long, isWake: Boolean) {
            if (pendingPings.size >= 128) pendingPings.removeFirst()
            pendingPings.addLast(target to isWake)
            lastPingTarget = target
        }

        private fun windowOpenLocked(): Boolean {
            if (rlWaiting) return false
            if (raw.queueSize() >= windowMax) return false
            if (pongSupported && totalDataWritten - ackedDataBytes >= windowMax) return false
            return true
        }

        private fun scheduleRlProbeLocked(delayMs: Long) {
            if (closed || !rlWaiting || rlJob?.isActive == true) return
            rlJob = scope.launch {
                delay(delayMs)
                val shouldSend: Boolean
                synchronized(lock) {
                    rlJob = null
                    shouldSend = !closed && rlWaiting
                    if (shouldSend) {
                        rlProbeSent = true
                        prioQ.addLast(Triple("""{"t":"ping"}""", true, false))
                    }
                }
                if (shouldSend) {
                    flushStep()
                    synchronized(lock) {
                        if (!closed && rlWaiting) scheduleRlProbeLocked(500L)
                    }
                }
            }
        }

        private fun scheduleDrainLocked() {
            if (closed || drainJob?.isActive == true) return
            drainJob = scope.launch {
                while (true) {
                    delay(10L)
                    if (!flushStep()) break
                }
            }
        }

        private fun flushStep(): Boolean {
            synchronized(lock) {
                if (flushing) {
                    flushDirty = true
                    return true
                }
                flushing = true
                flushDirty = false
            }
            var clearedFlushing = false
            try {
                while (true) {
                    val prio: Triple<String, Boolean, Boolean>?
                    val data: Pair<String, Long>?
                    val doClose: Pair<Int, String>?
                    synchronized(lock) {
                        flushDirty = false
                        if (closed) {
                            drainJob = null
                            flushing = false
                            clearedFlushing = true
                            return false
                        }
                        if (prioQ.isNotEmpty()) {
                            prio = prioQ.removeFirst()
                            if (prio.second) {
                                if (rlWaiting) {
                                    rlProbeSent = true
                                    if (prio.third) wakePingWritten = true
                                } else {
                                    pushPendingPingLocked(totalDataWritten, prio.third)
                                    if (prio.third) wakePingWritten = true
                                }
                            }
                            data = null
                            doClose = null
                        } else if (pendingClose && (dataQ.isEmpty() || !windowOpenLocked())) {
                            dataQ.clear()
                            queuedDataBytes = 0L
                            closed = true
                            rlWaiting = false
                            rlProbeSent = false
                            rlJob?.cancel(); rlJob = null
                            drainJob = null
                            prio = null
                            data = null
                            doClose = closeCode to closeReason
                        } else if (dataQ.isNotEmpty()) {
                            if (rlWaiting) {
                                drainJob = null
                                flushing = false
                                clearedFlushing = true
                                return false
                            }
                            if (!pongSupported && !pongGraceChecked && totalDataWritten - ackedDataBytes >= windowMax) {
                                if (graceJob == null) {
                                    graceJob = scope.launch {
                                        delay(40L)
                                        synchronized(lock) {
                                            graceJob = null
                                            pongGraceChecked = true
                                        }
                                        flushStep()
                                    }
                                }
                                drainJob = null
                                flushing = false
                                clearedFlushing = true
                                return false
                            }
                            if (!windowOpenLocked()) {
                                if (raw.queueSize() >= windowMax) {
                                    flushing = false
                                    clearedFlushing = true
                                    return true
                                }
                                drainJob = null
                                flushing = false
                                clearedFlushing = true
                                return false
                            }
                            prio = null
                            data = dataQ.removeFirst()
                            queuedDataBytes = (queuedDataBytes - data.second).coerceAtLeast(0L)
                            doClose = null
                        } else if (pendingClose) {
                            closed = true
                            rlWaiting = false
                            rlProbeSent = false
                            rlJob?.cancel(); rlJob = null
                            drainJob = null
                            prio = null
                            data = null
                            doClose = closeCode to closeReason
                        } else {
                            drainJob = null
                            flushing = false
                            clearedFlushing = true
                            return false
                        }
                    }
                    if (prio != null) {
                        if (!raw.send(prio.first)) {
                            synchronized(lock) { closed = true; drainJob = null; flushing = false }
                            clearedFlushing = true
                            return false
                        }
                    } else if (data != null) {
                        if (!raw.send(data.first)) {
                            synchronized(lock) { closed = true; drainJob = null; flushing = false }
                            clearedFlushing = true
                            return false
                        }
                        var sendPacePing = false
                        synchronized(lock) {
                            totalDataWritten += data.second
                            if ((pongSupported || !pongGraceChecked) && totalDataWritten - lastPingTarget >= paceStride) {
                                pushPendingPingLocked(totalDataWritten, false)
                                sendPacePing = true
                            }
                        }
                        if (sendPacePing && !raw.send("""{"t":"ping"}""")) {
                            synchronized(lock) { closed = true; drainJob = null; flushing = false }
                            clearedFlushing = true
                            return false
                        }
                    } else if (doClose != null) {
                        runCatching { raw.close(doClose.first, doClose.second) }
                        synchronized(lock) { flushing = false }
                        clearedFlushing = true
                        return false
                    }
                    synchronized(lock) {
                        if (!flushDirty && prioQ.isEmpty() && (dataQ.isEmpty() || !windowOpenLocked()) && !pendingClose) {
                            if (dataQ.isNotEmpty() && raw.queueSize() >= windowMax) {
                                flushing = false
                                clearedFlushing = true
                                return true
                            }
                            drainJob = null
                            flushing = false
                            clearedFlushing = true
                            return false
                        }
                    }
                }
            } finally {
                if (!clearedFlushing) {
                    synchronized(lock) { flushing = false }
                }
            }
        }

        fun sendData(text: String): Boolean {
            val bytes = utf8Len(text)
            synchronized(lock) {
                if (closed || pendingClose) return false
                totalEnqueuedData += bytes
                if (queuedDataBytes + bytes > 8L * 1024L * 1024L) {
                    closed = true
                    return false
                }
                dataQ.addLast(text to bytes)
                queuedDataBytes += bytes
            }
            flushStep()
            synchronized(lock) {
                if (closed) return false
                if (dataQ.isNotEmpty() && raw.queueSize() >= windowMax) scheduleDrainLocked()
            }
            return true
        }

        fun sendPriority(text: String, isWakePing: Boolean = false): Boolean {
            val isPing = text == """{"t":"ping"}"""
            synchronized(lock) {
                if (closed || pendingClose) return false
                if (prioQ.size >= 64) return true
                prioQ.addLast(Triple(text, isPing, isWakePing))
            }
            flushStep()
            synchronized(lock) {
                if (!closed && prioQ.isNotEmpty()) scheduleDrainLocked()
                return !closed
            }
        }

        fun onPong(): Boolean {
            val satisfiedWake: Boolean
            val shouldFlush: Boolean
            synchronized(lock) {
                val wasPong = pongSupported
                pongSupported = true
                graceJob?.cancel()
                graceJob = null
                if (!wasPong && pongGraceChecked) {
                    pendingPings.clear()
                    ackedDataBytes = totalDataWritten
                    lastPingTarget = totalDataWritten
                }
                if (rlWaiting) {
                    satisfiedWake = wakePingWritten || rlProbeSent
                    wakePingWritten = false
                    if (rlProbeSent) {
                        rlWaiting = false
                        rlProbeSent = false
                        rlJob?.cancel()
                        rlJob = null
                        pendingPings.clear()
                        ackedDataBytes = totalDataWritten
                        lastPingTarget = totalDataWritten
                        shouldFlush = true
                    } else {
                        shouldFlush = false
                    }
                } else {
                    val entry = pendingPings.removeFirstOrNull()
                    if (entry != null) {
                        if (entry.first > ackedDataBytes) ackedDataBytes = entry.first
                        satisfiedWake = entry.second || wakePingWritten
                    } else {
                        ackedDataBytes = totalDataWritten
                        satisfiedWake = true
                    }
                    wakePingWritten = false
                    shouldFlush = true
                }
            }
            if (shouldFlush) flushStep()
            return satisfiedWake
        }

        fun onRateLimited() {
            synchronized(lock) {
                pongSupported = true
                graceJob?.cancel()
                graceJob = null
                pendingPings.clear()
                ackedDataBytes = totalDataWritten
                lastPingTarget = totalDataWritten
                if (!rlWaiting) {
                    rlWaiting = true
                    rlProbeSent = false
                    scheduleRlProbeLocked(250L)
                }
            }
        }

        fun progressSnapshot(): PingProgress {
            synchronized(lock) {
                return if (pongSupported) {
                    PingProgress(true, ackedDataBytes)
                } else {
                    PingProgress(false, (totalEnqueuedData - (queuedDataBytes + raw.queueSize())).coerceAtLeast(0L))
                }
            }
        }

        fun cancelImmediate() {
            synchronized(lock) {
                closed = true
                pendingClose = false
                prioQ.clear()
                dataQ.clear()
                pendingPings.clear()
                queuedDataBytes = 0L
                rlWaiting = false
                rlProbeSent = false
                rlJob?.cancel()
                rlJob = null
                drainJob?.cancel()
                drainJob = null
                graceJob?.cancel()
                graceJob = null
            }
            runCatching { raw.cancel() }
        }
    }
    private val wakeProbeActive = ConcurrentHashMap.newKeySet<Int>()
    private val probeJobs = ConcurrentHashMap<Int, Job>()
    private val connectingEps = ConcurrentHashMap.newKeySet<Int>()
    private val connectGens = ConcurrentHashMap<Int, Long>()
    private val nextConnectGen = java.util.concurrent.atomic.AtomicLong(1L)
    private val connectingSockets = ConcurrentHashMap<Int, WebSocket>()
    private val peerPcGens = ConcurrentHashMap<String, Long>()
    private val reconnectJobs = ConcurrentHashMap<Int, Job>()
    private val reconnectAttempts = ConcurrentHashMap<Int, Int>()
    private val fatalEps = ConcurrentHashMap.newKeySet<Int>()
    private val peerTransports = ConcurrentHashMap<String, PeerTransport>()
    private val peerFps = ConcurrentHashMap<String, Fingerprint>()
    private val peerKeys = ConcurrentHashMap<String, PeerPublicKeys>()
    private val okHttpClients = ConcurrentHashMap<Int, okhttp3.OkHttpClient>()
    private val pendingInitial = AtomicInteger(totalEndpoints)
    private val peers = ConcurrentHashMap<String, RtcPeerAdapter>()
    private val closed = AtomicBoolean(false)
    private val wsClosedEmitted = AtomicBoolean(false)
    @Volatile
    private var resolvedEndpoints: List<RoomEndpoint> = emptyList()
    private val maxReconnectDelayMs: Long = maxOf(250L, options.maxReconnectDelayMs)
    private val pingTimeoutMs: Long = maxOf(200L, options.pingTimeoutMs)
    private val wakeProbeTimeoutMs: Long = maxOf(100L, options.wakeProbeTimeoutMs)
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
            room.resolvedEndpoints = resolved
            room.lastRevGen = initRevGen
            room.emitEvent(RoomEvent.ConnectionStatusChanged(RoomConnectionStatus(state = "connecting", totalEndpoints = resolved.size)))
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
                    val gen = room.nextConnectGen.getAndIncrement()
                    room.connectGens[idx] = gen
                    room.connectingEps.add(idx)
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
                            room.connectingSockets.remove(idx, webSocket)
                            if (room.connectGens[idx] == gen) {
                                room.connectingEps.remove(idx)
                            }
                            room.pendingInitial.updateAndGet { maxOf(0, it - 1) }
                            val join = JsonObject().apply {
                                addProperty("t", "join")
                                addProperty("room", roomId)
                                addProperty("peer", pid)
                            }
                            var duplicate = false
                            var joinFailed = false
                            synchronized(room.socketInstallLock) {
                                if (room.closed.get() || room.fatalEps.contains(idx) || room.connectGens[idx] != gen || room.openSockets.containsKey(idx)) {
                                    duplicate = true
                                } else if (!webSocket.send(ap2pGson.toJson(join))) {
                                    joinFailed = true
                                } else {
                                    val pw = PacedWs(webSocket, room.scope)
                                    room.openSockets[idx] = webSocket
                                    room.pacedSockets[idx] = pw
                                    room.socketOpenedAtNs[idx] = System.nanoTime()
                                    pw.sendPriority("""{"t":"ping"}""", isWakePing = false)
                                }
                            }
                            if (duplicate) {
                                webSocket.close(1000, "duplicate")
                                synchronized(lock) {
                                    settled++
                                    if (!ready.isCompleted && settled == resolved.size) {
                                        if (room.openSockets.isNotEmpty()) {
                                            settleJob?.cancel()
                                            settleJob = null
                                            ready.complete(Unit)
                                        } else {
                                            settleJob?.cancel()
                                            settleJob = null
                                            ready.completeExceptionally(lastErr ?: Ap2pException("all room endpoints failed"))
                                        }
                                    }
                                }
                                return
                            }
                            if (joinFailed) {
                                webSocket.cancel()
                                val err = Ap2pException("WebSocket join send failed")
                                var shouldRetry = false
                                var shouldClose = false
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
                                    } else if (!room.closed.get()) {
                                        shouldRetry = room.options.autoReconnect && !room.fatalEps.contains(idx)
                                        shouldClose = !shouldRetry && room.openSockets.isEmpty() && room.pendingInitial.get() == 0 && room.reconnectJobs.isEmpty() && room.connectingEps.isEmpty()
                                    }
                                }
                                if (shouldRetry) {
                                    room.scheduleReconnect(idx)
                                } else if (shouldClose) {
                                    room.emitWsClosedOnce()
                                }
                                return
                            }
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
                                room.handleEndpointClosed(idx, webSocket)
                                return
                            }
                            room.handleWsText(idx, text, webSocket)
                        }

                        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                            room.handleEndpointClosed(idx, webSocket)
                        }

                        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                            room.connectingSockets.remove(idx, webSocket)
                            if (!opened.get()) {
                                val stillCurrent = room.connectGens[idx] == gen
                                if (stillCurrent) {
                                    room.connectingEps.remove(idx)
                                }
                                room.pendingInitial.updateAndGet { maxOf(0, it - 1) }
                                val err = Ap2pException("WebSocket connect failed: ${t.message}", t)
                                var shouldRetry = false
                                var shouldClose = false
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
                                    } else if (stillCurrent && !room.closed.get()) {
                                        shouldRetry = room.options.autoReconnect && !room.fatalEps.contains(idx)
                                        shouldClose = !shouldRetry && room.openSockets.isEmpty() && room.pendingInitial.get() == 0 && room.reconnectJobs.isEmpty() && room.connectingEps.isEmpty()
                                    }
                                }
                                if (shouldRetry) {
                                    room.scheduleReconnect(idx)
                                } else if (shouldClose) {
                                    room.emitWsClosedOnce()
                                }
                            } else {
                                room.handleEndpointClosed(idx, webSocket)
                            }
                        }
                    }
                    val ws = client.newWebSocket(reqBuilder.build(), listener)
                    allWs[idx] = ws
                    if (room.connectGens[idx] == gen && !opened.get()) {
                        room.connectingSockets[idx] = ws
                    }
                }
                ready.await()
                room.emitJoinedStatus()
                if (options.autoReconnect) {
                    for (idx in resolved.indices) {
                        if (!room.openSockets.containsKey(idx) && !room.connectingEps.contains(idx) && !room.fatalEps.contains(idx)) {
                            room.scheduleReconnect(idx)
                        }
                    }
                }
                room.startLoops()
                return room
            } catch (t: Throwable) {
                allWs.values.forEach { runCatching { it.cancel() } }
                runCatching { room.close() }
                throw t
            }
        }
    }

    private fun emitWsClosedOnce(reason: String = "ws_closed") {
        if (!closed.get() && wsClosedEmitted.compareAndSet(false, true)) {
            emitEvent(RoomEvent.ConnectionStatusChanged(RoomConnectionStatus(state = "closed", reason = reason)))
            emitEvent(RoomEvent.WsClosed)
        }
    }

    private fun emitJoinedStatus() {
        if (closed.get()) return
        wsClosedEmitted.set(false)
        emitEvent(
            RoomEvent.ConnectionStatusChanged(
                RoomConnectionStatus(
                    state = "joined",
                    activeEndpoints = openSockets.size,
                    totalEndpoints = resolvedEndpoints.size,
                )
            )
        )
    }

    private fun refreshPeerTransport(remote: String) {
        if (closed.get()) return
        val t = PeerTransport.fromWire(runCatching { engine.peerTransport(remote) }.getOrNull())
        if (t == null) {
            peerTransports.remove(remote)
            return
        }
        val prev = peerTransports.put(remote, t)
        if (prev != t) {
            emitEvent(RoomEvent.PeerTransportChanged(remote, t))
        }
    }

    private fun scheduleReconnect(idx: Int) {
        if (
            closed.get() ||
            !options.autoReconnect ||
            fatalEps.contains(idx) ||
            openSockets.containsKey(idx) ||
            connectingEps.contains(idx) ||
            reconnectJobs.containsKey(idx) ||
            idx < 0 ||
            idx >= resolvedEndpoints.size
        ) return
        val attempt = reconnectAttempts.compute(idx) { _, v -> (v ?: 0) + 1 } ?: 1
        if (openSockets.isEmpty()) {
            emitEvent(
                RoomEvent.ConnectionStatusChanged(
                    RoomConnectionStatus(state = "reconnecting", attempt = attempt, totalEndpoints = resolvedEndpoints.size)
                )
            )
        }
        val baseMs = minOf(maxReconnectDelayMs.toDouble(), 500.0 * 2.0.pow((attempt - 1).toDouble()))
        val jitter = 0.75 + 0.5 * ThreadLocalRandom.current().nextDouble()
        val delayMs = maxOf(100L, (baseMs * jitter).toLong())
        lateinit var job: Job
        job = scope.launch {
            delay(delayMs)
            reconnectJobs.remove(idx, job)
            attemptReconnect(idx)
        }
        reconnectJobs[idx] = job
    }

    private fun attemptReconnect(idx: Int) {
        if (
            closed.get() ||
            fatalEps.contains(idx) ||
            openSockets.containsKey(idx) ||
            idx < 0 ||
            idx >= resolvedEndpoints.size
        ) return
        if (!connectingEps.add(idx)) return
        val gen = nextConnectGen.getAndIncrement()
        connectGens[idx] = gen
        val ep = resolvedEndpoints[idx]
        val client = okHttpClients.computeIfAbsent(idx) { buildOkHttpClient(ep.proxy, ep.hostHeader) }
        val reqBuilder = Request.Builder().url(ep.wsUrl)
        if (!ep.originHeader.isNullOrBlank()) {
            reqBuilder.header("Origin", ep.originHeader)
        }
        val opened = AtomicBoolean(false)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                opened.set(true)
                connectingSockets.remove(idx, webSocket)
                val join = JsonObject().apply {
                    addProperty("t", "join")
                    addProperty("room", roomId)
                    addProperty("peer", peerId)
                }
                var duplicate = false
                var joinFailed = false
                synchronized(socketInstallLock) {
                    if (closed.get() || fatalEps.contains(idx) || connectGens[idx] != gen || openSockets.containsKey(idx)) {
                        duplicate = true
                    } else if (!webSocket.send(ap2pGson.toJson(join))) {
                        joinFailed = true
                    } else {
                        val pw = PacedWs(webSocket, scope)
                        openSockets[idx] = webSocket
                        pacedSockets[idx] = pw
                        socketOpenedAtNs[idx] = System.nanoTime()
                        pw.sendPriority("""{"t":"ping"}""", isWakePing = false)
                    }
                }
                if (connectGens[idx] == gen) {
                    connectingEps.remove(idx)
                }
                if (duplicate) {
                    webSocket.close(1000, "duplicate")
                    return
                }
                if (joinFailed) {
                    webSocket.cancel()
                    if (options.autoReconnect && !fatalEps.contains(idx)) {
                        scheduleReconnect(idx)
                    } else if (openSockets.isEmpty() && pendingInitial.get() == 0 && reconnectJobs.isEmpty() && connectingEps.isEmpty()) {
                        emitWsClosedOnce(if (fatalEps.isEmpty()) "ws_closed" else "relay_rejected")
                    }
                    return
                }
                emitJoinedStatus()
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (text.toByteArray(Charsets.UTF_8).size > MAX_WS_MESSAGE_BYTES) {
                    webSocket.close(1009, "message too big")
                    handleEndpointClosed(idx, webSocket)
                    return
                }
                handleWsText(idx, text, webSocket)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                connectingSockets.remove(idx, webSocket)
                if (!opened.get()) {
                    if (connectGens[idx] == gen) {
                        connectingEps.remove(idx)
                        if (options.autoReconnect && !fatalEps.contains(idx)) {
                            scheduleReconnect(idx)
                        } else if (openSockets.isEmpty() && pendingInitial.get() == 0 && reconnectJobs.isEmpty() && connectingEps.isEmpty()) {
                            emitWsClosedOnce(if (fatalEps.isEmpty()) "ws_closed" else "relay_rejected")
                        }
                    }
                } else {
                    handleEndpointClosed(idx, webSocket)
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                connectingSockets.remove(idx, webSocket)
                if (!opened.get()) {
                    if (connectGens[idx] == gen) {
                        connectingEps.remove(idx)
                        if (options.autoReconnect && !fatalEps.contains(idx)) {
                            scheduleReconnect(idx)
                        } else if (openSockets.isEmpty() && pendingInitial.get() == 0 && reconnectJobs.isEmpty() && connectingEps.isEmpty()) {
                            emitWsClosedOnce(if (fatalEps.isEmpty()) "ws_closed" else "relay_rejected")
                        }
                    }
                } else {
                    handleEndpointClosed(idx, webSocket)
                }
            }
        }
        val ws = client.newWebSocket(reqBuilder.build(), listener)
        if (connectGens[idx] == gen && !opened.get()) {
            connectingSockets[idx] = ws
        }
    }

    private fun clearPingState(idx: Int) {
        pingDeadlinesNs.remove(idx)
        wakeProbeActive.remove(idx)
        probeJobs.remove(idx)?.cancel()
    }

    private fun armPingDeadline(idx: Int, ws: WebSocket, isWakeProbe: Boolean) {
        val nowNs = System.nanoTime()
        val timeoutMs = if (isWakeProbe) wakeProbeTimeoutMs else pingTimeoutMs
        val newDeadline = nowNs + timeoutMs * 1_000_000L
        if (isWakeProbe) wakeProbeActive.add(idx)
        val existing = pingDeadlinesNs[idx]
        if (existing != null && existing.deadlineNs <= newDeadline) return
        val armedAt = existing?.armedAtNs ?: nowNs
        val baseline = existing?.baseline ?: (pacedSockets[idx]?.progressSnapshot() ?: PingProgress(false, 0L))
        pingDeadlinesNs[idx] = PingProbeState(armedAt, newDeadline, timeoutMs, baseline)
        probeJobs.remove(idx)?.cancel()
        scheduleProbeTimeout(idx, ws, timeoutMs)
    }

    private fun scheduleProbeTimeout(idx: Int, ws: WebSocket, waitMs: Long) {
        lateinit var job: Job
        job = scope.launch {
            delay(waitMs)
            if (!probeJobs.remove(idx, job)) return@launch
            val st = pingDeadlinesNs[idx]
            if (closed.get() || openSockets[idx] !== ws || st == null) return@launch
            val nowNs = System.nanoTime()
            val maxExtNs = 30_000_000_000L
            val elapsedNs = (nowNs - st.armedAtNs).coerceAtLeast(0L)
            val cur = pacedSockets[idx]?.progressSnapshot() ?: PingProgress(false, 0L)
            val progressed = if (cur.pongMode != st.baseline.pongMode) {
                elapsedNs < maxExtNs
            } else {
                cur.value > st.baseline.value
            }
            if (progressed && elapsedNs < maxExtNs) {
                val remainMs = ((maxExtNs - elapsedNs) / 1_000_000L).coerceAtLeast(1L)
                val nextWait = minOf(st.windowMs, remainMs)
                st.baseline = cur
                st.deadlineNs = nowNs + nextWait * 1_000_000L
                scheduleProbeTimeout(idx, ws, nextWait)
                return@launch
            }
            val wasWake = wakeProbeActive.contains(idx)
            clearPingState(idx)
            handleEndpointClosed(idx, ws, immediateReconnect = wasWake)
        }
        probeJobs[idx] = job
    }

    fun wake() {
        if (closed.get()) return
        val wasFatal = fatalEps.toList()
        fatalEps.clear()
        var hadFatalRoster = false
        for (idx in wasFatal) {
            clearPingState(idx)
            socketOpenedAtNs.remove(idx)
            openSockets.remove(idx)?.let { runCatching { it.cancel() } }
            pacedSockets.remove(idx)?.cancelImmediate()
            synchronized(rosterLock) {
                if (endpointRosters.remove(idx) != null) hadFatalRoster = true
            }
        }
        if (hadFatalRoster) syncRoster()
        val nowNs = System.nanoTime()
        val dead = mutableListOf<Pair<Int, WebSocket>>()
        for ((idx, ws) in openSockets.entries) {
            val opened = socketOpenedAtNs[idx]
            if (opened != null && nowNs - opened >= 10_000_000_000L) {
                reconnectAttempts[idx] = 0
            }
            val ok = pacedSockets[idx]?.takeIf { it.raw === ws }?.sendPriority("""{"t":"ping"}""", isWakePing = true)
                ?: ws.send("""{"t":"ping"}""")
            if (!ok) {
                dead.add(idx to ws)
            } else {
                armPingDeadline(idx, ws, isWakeProbe = true)
            }
        }
        dead.forEach { (idx, ws) -> handleEndpointClosed(idx, ws, immediateReconnect = true) }
        for (idx in resolvedEndpoints.indices) {
            if (!openSockets.containsKey(idx)) {
                reconnectJobs.remove(idx)?.cancel()
                connectGens[idx] = nextConnectGen.getAndIncrement()
                connectingEps.remove(idx)
                connectingSockets.remove(idx)?.let { runCatching { it.cancel() } }
                reconnectAttempts[idx] = 0
                attemptReconnect(idx)
            }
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

    private fun handleEndpointClosed(idx: Int, wsRef: WebSocket? = null, immediateReconnect: Boolean = false) {
        if (closed.get()) return
        if (wsRef != null) {
            if (!openSockets.remove(idx, wsRef)) return
            pacedSockets.remove(idx)?.cancelImmediate()
            runCatching { wsRef.cancel() }
        } else {
            openSockets.remove(idx)?.let { runCatching { it.cancel() } }
            pacedSockets.remove(idx)?.cancelImmediate()
        }
        clearPingState(idx)
        socketOpenedAtNs.remove(idx)
        val hadRoster = synchronized(rosterLock) {
            endpointRosters.remove(idx) != null
        }
        if (hadRoster) {
            syncRoster()
        }
        if (immediateReconnect && !fatalEps.contains(idx) && idx in resolvedEndpoints.indices) {
            reconnectJobs.remove(idx)?.cancel()
            connectGens[idx] = nextConnectGen.getAndIncrement()
            connectingEps.remove(idx)
            connectingSockets.remove(idx)?.let { runCatching { it.cancel() } }
            reconnectAttempts[idx] = 0
            if (openSockets.isEmpty()) {
                emitEvent(
                    RoomEvent.ConnectionStatusChanged(
                        RoomConnectionStatus(state = "reconnecting", attempt = 1, totalEndpoints = resolvedEndpoints.size)
                    )
                )
            }
            attemptReconnect(idx)
        } else if (options.autoReconnect && !fatalEps.contains(idx)) {
            scheduleReconnect(idx)
        } else if (openSockets.isEmpty() && pendingInitial.get() == 0 && reconnectJobs.isEmpty() && connectingEps.isEmpty()) {
            emitWsClosedOnce(if (fatalEps.isEmpty()) "ws_closed" else "relay_rejected")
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
                                    enqueueOutOps(deferred)
                                }
                            }
                            drainOutOps()
                        }
                    }
                }
                feed(JsonObject().apply { addProperty("type", "timer_tick") })
                val nowNs = System.nanoTime()
                val pingIntervalNs = minOf(20_000_000_000L, pingTimeoutMs * 2_000_000L)
                if (nowNs - lastPingNs >= pingIntervalNs) {
                    lastPingNs = nowNs
                    val dead = mutableListOf<Pair<Int, WebSocket>>()
                    for ((idx, ws) in openSockets.entries) {
                        val opened = socketOpenedAtNs[idx]
                        if (opened != null && nowNs - opened >= 10_000_000_000L) {
                            reconnectAttempts[idx] = 0
                        }
                        val ok = pacedSockets[idx]?.takeIf { it.raw === ws }?.sendPriority("""{"t":"ping"}""", isWakePing = false)
                            ?: ws.send("""{"t":"ping"}""")
                        if (!ok) {
                            dead.add(idx to ws)
                        } else {
                            armPingDeadline(idx, ws, isWakeProbe = false)
                        }
                    }
                    dead.forEach { (idx, ws) -> handleEndpointClosed(idx, ws) }
                }
            }
        }
    }

    private fun handleWsText(idx: Int, raw: String, wsRef: WebSocket? = null) {
        if (closed.get()) return
        if (wsRef != null && openSockets[idx] !== wsRef) return
        val msg = try { ap2pGson.fromJson(raw, JsonObject::class.java) } catch (_: Exception) { return }
        val kind = msg.get("t")?.takeIf { !it.isJsonNull }?.asString
            ?: msg.get("type")?.takeIf { !it.isJsonNull }?.asString
        val errCode = msg.get("code")?.takeIf { !it.isJsonNull }?.asString
        val isRateLimitedErr = kind == "error" && (errCode == "rate-limited" || errCode == "app-rate-limited")
        if (kind == "pong") {
            val sat = pacedSockets[idx]?.takeIf { wsRef == null || it.raw === wsRef }?.onPong() ?: true
            if (sat || !wakeProbeActive.contains(idx)) {
                clearPingState(idx)
            }
            reconnectAttempts[idx] = 0
            return
        }
        if (isRateLimitedErr) {
            pacedSockets[idx]?.takeIf { wsRef == null || it.raw === wsRef }?.onRateLimited()
            clearPingState(idx)
        } else if (!wakeProbeActive.contains(idx)) {
            clearPingState(idx)
        }
        when (kind) {
            "error" -> {
                val code = msg.get("code")?.takeIf { !it.isJsonNull }?.asString ?: "unknown"
                val emsg = msg.get("message")?.takeIf { !it.isJsonNull }?.asString
                if (code in FATAL_RELAY_ERROR_CODES) {
                    fatalEps.add(idx)
                    reconnectJobs.remove(idx)?.cancel()
                } else {
                    reconnectAttempts.compute(idx) { _, v -> maxOf(1, (v ?: 0) + 1) }
                }
                emitEvent(RoomEvent.RelayError(code, emsg, idx))
            }
            "peers" -> {
                reconnectAttempts[idx] = 0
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
            enqueueOutOps(deferred)
        }
        drainOutOps()
    }

    private fun feed(input: JsonObject) {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            feedLocked(input, deferred)
            enqueueOutOps(deferred)
        }
        drainOutOps()
    }

    private fun feedChecked(input: JsonObject) {
        val deferred = mutableListOf<() -> Unit>()
        synchronized(feedLock) {
            if (closed.get()) throw Ap2pException("room closed")
            val nowMs = System.currentTimeMillis().toULong()
            val cmdsStr = wrapFfi { engine.handleInputJson(nowMs, ap2pGson.toJson(input)) }
            dispatchCmdsLocked(ap2pGson.fromJson(cmdsStr, JsonArray::class.java), deferred)
            enqueueOutOps(deferred)
        }
        drainOutOps()
    }

    private fun feedLocked(input: JsonObject, deferred: MutableList<() -> Unit>) {
        if (closed.get()) return
        if (input.has("pc_gen")) {
            val gen = runCatching { input.remove("pc_gen").asLong }.getOrNull()
            val pid = when {
                input.has("peer_id") && !input.get("peer_id").isJsonNull -> input.get("peer_id").asString
                input.has("from") && !input.get("from").isJsonNull -> input.get("from").asString
                else -> null
            }
            if (gen != null && pid != null && peerPcGens[pid] != gen) return
        }
        val nowMs = System.currentTimeMillis().toULong()
        val cmdsStr = try {
            wrapFfi { engine.handleInputJson(nowMs, ap2pGson.toJson(input)) }
        } catch (_: Ap2pException) {
            return
        }
        dispatchCmdsLocked(ap2pGson.fromJson(cmdsStr, JsonArray::class.java), deferred)
        val it = input.get("type")?.takeIf { !it.isJsonNull }?.asString
        if (it == "dc_open" || it == "dc_closed") {
            input.get("peer_id")?.takeIf { !it.isJsonNull }?.asString?.let { refreshPeerTransport(it) }
        }
    }

    private fun dispatchCmdsLocked(cmds: JsonArray, deferred: MutableList<() -> Unit>) {
        val trustUpdates = mutableListOf<Pair<String, Boolean>>()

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
                    val dead = mutableListOf<Pair<Int, WebSocket>>()
                    for ((idx, ws) in sockets) {
                        val ok = pacedSockets[idx]?.takeIf { it.raw === ws }?.sendData(frameStr)
                            ?: ws.send(frameStr)
                        if (!ok) {
                            dead.add(idx to ws)
                        }
                    }
                    dead.forEach { (i, ws) -> deferred.add { handleEndpointClosed(i, ws) } }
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
                    peers.remove(remote)?.let { old -> deferred.add { old.close() } }
                    val pcGen = (peerPcGens[remote] ?: 0L) + 1L
                    peerPcGens[remote] = pcGen
                    val cbs = RtcCallbacks(
                        onLocalOffer = { sdp ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_offer")
                                addProperty("peer_id", remote)
                                addProperty("sdp", sdp)
                                addProperty("pc_gen", pcGen)
                            })
                        },
                        onLocalAnswer = { sdp ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_answer")
                                addProperty("peer_id", remote)
                                addProperty("sdp", sdp)
                                addProperty("pc_gen", pcGen)
                            })
                        },
                        onLocalIceCandidate = { cand ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "local_ice_candidate")
                                addProperty("peer_id", remote)
                                addProperty("pc_gen", pcGen)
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
                                addProperty("pc_gen", pcGen)
                            })
                        },
                        onDcClosed = {
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_closed")
                                addProperty("peer_id", remote)
                                addProperty("pc_gen", pcGen)
                            })
                        },
                        onDcText = { text ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_text")
                                addProperty("from", remote)
                                addProperty("text", text)
                                addProperty("pc_gen", pcGen)
                            })
                        },
                        onDcBinary = { data ->
                            scheduleFeed(JsonObject().apply {
                                addProperty("type", "dc_binary")
                                addProperty("from", remote)
                                addProperty("data_b64", Base64.getEncoder().encodeToString(data))
                                addProperty("pc_gen", pcGen)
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
                    val remote = c.get("peer_id").asString
                    peerPcGens[remote] = (peerPcGens[remote] ?: 0L) + 1L
                    val a = peers.remove(remote)
                    if (a != null) deferred.add { a.close() }
                    refreshPeerTransport(remote)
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
                    if (fp != null) peerFps[remote] = fp
                    val pks = runCatching { engine.peerPublicKeysJson(remote) }.getOrNull()?.let { PeerPublicKeys.fromJson(it) }
                    if (pks != null) peerKeys[remote] = pks
                    emitEvent(RoomEvent.PeerVerified(remote, fp, pks, delInfo))
                    refreshPeerTransport(remote)
                    val trusted = runCatching { options.allowsDirect(remote, fp) }.getOrDefault(false)
                    trustUpdates.add(remote to trusted)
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
                "emit_peer_left" -> {
                    val left = c.get("peer_id").asString
                    peerPcGens[left] = (peerPcGens[left] ?: 0L) + 1L
                    peerTransports.remove(left)
                    peerFps.remove(left)
                    peerKeys.remove(left)
                    emitEvent(RoomEvent.PeerLeft(left))
                }
                "emit_message" -> emitEvent(RoomEvent.Message(c.get("from").asString, c.get("payload")))
                "emit_binary" -> emitEvent(
                    RoomEvent.Binary(c.get("from").asString, Base64.getDecoder().decode(c.get("data_b64").asString))
                )
                "emit_assembly_dropped" -> emitEvent(
                    RoomEvent.AssemblyDropped(c.get("from").asString, c.get("id").asString, c.get("reason").asString)
                )
                "emit_direct_policy_changed" -> {
                    val pid = c.get("peer_id").asString
                    emitEvent(RoomEvent.DirectPolicyChanged(pid, c.get("allow_direct").asBoolean))
                    refreshPeerTransport(pid)
                }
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
        trustUpdates.forEach { (target, trusted) ->
            feedLocked(
                JsonObject().apply {
                    addProperty("type", "set_peer_direct_trust")
                    addProperty("peer_id", target)
                    addProperty("trusted", trusted)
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

    private fun flushPendingCommandsLocked(deferred: MutableList<() -> Unit>) {
        if (closed.get()) return
        runCatching {
            val raw = wrapFfi { engine.drainPendingCommandsJson() }
            val arr = ap2pGson.fromJson(raw, JsonArray::class.java)
            if (arr.size() > 0) dispatchCmdsLocked(arr, deferred)
        }
    }

    fun sendJsonTo(to: String, payload: Any) {
        val deferred = mutableListOf<() -> Unit>()
        try {
            synchronized(feedLock) {
                if (closed.get()) throw Ap2pException("room closed")
                try {
                    val raw = try {
                        wrapFfi { engine.sendJsonToJson(System.currentTimeMillis().toULong(), to, ap2pGson.toJson(payload)) }
                    } catch (t: Throwable) {
                        flushPendingCommandsLocked(deferred)
                        throw t
                    }
                    dispatchCmdsLocked(ap2pGson.fromJson(raw, JsonArray::class.java), deferred)
                } finally {
                    enqueueOutOps(deferred)
                }
            }
        } finally {
            drainOutOps()
        }
    }

    fun sendBinaryTo(to: String, data: ByteArray) {
        val deferred = mutableListOf<() -> Unit>()
        try {
            synchronized(feedLock) {
                if (closed.get()) throw Ap2pException("room closed")
                try {
                    val raw = try {
                        wrapFfi { engine.sendBinaryToJson(System.currentTimeMillis().toULong(), to, data) }
                    } catch (t: Throwable) {
                        flushPendingCommandsLocked(deferred)
                        throw t
                    }
                    dispatchCmdsLocked(ap2pGson.fromJson(raw, JsonArray::class.java), deferred)
                } finally {
                    enqueueOutOps(deferred)
                }
            }
        } finally {
            drainOutOps()
        }
    }

    fun sendBlob(to: String, plaintext: ByteArray, chunkSize: UInt = DEFAULT_BLOB_CHUNK_SIZE): BlobSender {
        val sender = BlobSender(to, plaintext, chunkSize)
        sendBinaryTo(to, sender.offerFrame())
        return sender
    }

    fun peerPublicKeys(peerId: String): PeerPublicKeys? {
        if (closed.get()) return null
        peerKeys[peerId]?.let { return it }
        return runCatching { engine.peerPublicKeysJson(peerId) }.getOrNull()?.let { PeerPublicKeys.fromJson(it) }
    }

    fun peerIdentity(peerId: String): PeerIdentityInfo? {
        if (closed.get()) return null
        val fp = peerFps[peerId] ?: return null
        val pks = peerPublicKeys(peerId) ?: return null
        return PeerIdentityInfo(fp, pks, peerDelegation(peerId))
    }

    fun peerTransport(peerId: String): PeerTransport? {
        if (closed.get()) return null
        return PeerTransport.fromWire(runCatching { engine.peerTransport(peerId) }.getOrNull())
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
            enqueueOutOps(deferred)
        }
        drainOutOps()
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
        synchronized(feedLock) {
            if (!closed.compareAndSet(false, true)) return
        }
        synchronized(outLock) {
            outClosed = true
            outLock.notifyAll()
        }
        drainOutOps(waitForDrainMs = 1000L)
        try {
            rtcQueue.close()
            reconnectJobs.values.forEach { it.cancel() }
            reconnectJobs.clear()
            probeJobs.values.forEach { it.cancel() }
            probeJobs.clear()
            pingDeadlinesNs.clear()
            wakeProbeActive.clear()
            connectingSockets.values.forEach { runCatching { it.cancel() } }
            connectingSockets.clear()
            connectingEps.clear()
            fatalEps.clear()
            scope.cancel()
            peers.values.forEach { runCatching { it.close() } }
            peers.clear()
            peerPcGens.clear()
            openSockets.values.forEach { ws -> runCatching { ws.send("""{"t":"leave"}""") } }
        } finally {
            pacedSockets.clear()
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
