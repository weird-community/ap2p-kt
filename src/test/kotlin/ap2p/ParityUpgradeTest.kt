package ap2p

import com.google.gson.JsonObject
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.test.*

private const val WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

private fun wsWriteText(out: OutputStream, s: String) {
    val data = s.toByteArray(Charsets.UTF_8)
    val hdr = ByteArrayOutputStream()
    hdr.write(0x81)
    when {
        data.size < 126 -> hdr.write(data.size)
        data.size < 65536 -> {
            hdr.write(126)
            hdr.write((data.size ushr 8) and 0xFF)
            hdr.write(data.size and 0xFF)
        }
        else -> throw IllegalArgumentException("frame too large")
    }
    synchronized(out) {
        out.write(hdr.toByteArray())
        out.write(data)
        out.flush()
    }
}

private fun wsReadText(inp: DataInputStream): String? {
    val b0 = inp.read()
    if (b0 < 0) return null
    val b1 = inp.read()
    if (b1 < 0) return null
    val opcode = b0 and 0x0F
    if (opcode == 0x8) return null
    val masked = (b1 and 0x80) != 0
    var len = b1 and 0x7F
    if (len == 126) {
        len = inp.readUnsignedShort()
    } else if (len == 127) {
        len = inp.readLong().toInt()
    }
    val mask = if (masked) ByteArray(4).also { inp.readFully(it) } else null
    val payload = ByteArray(len)
    inp.readFully(payload)
    if (mask != null) {
        for (i in payload.indices) {
            payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
        }
    }
    return if (opcode == 0x1) String(payload, Charsets.UTF_8) else ""
}

private class ParityRelay(
    rejectCode: String? = null,
    private val closeOnReject: Boolean = true,
) : AutoCloseable {
    private val server = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
    val url: String = "ws://127.0.0.1:${server.localPort}/ws"
    private val rooms = ConcurrentHashMap<String, ConcurrentHashMap<String, OutputStream>>()
    val rejectNext = AtomicReference<String?>(rejectCode)
    val joinCount = AtomicInteger(0)

    init {
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val sock = try { server.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) { serve(sock) }
            }
        }
    }

    private fun serve(sock: Socket) {
        var joinedRoom: String? = null
        var joinedPeer: String? = null
        val out = sock.getOutputStream()
        try {
            val inp = DataInputStream(BufferedInputStream(sock.getInputStream()))
            val headBuf = ByteArrayOutputStream()
            var state = 0
            while (true) {
                val c = inp.read()
                if (c < 0) return
                headBuf.write(c)
                state = when {
                    (state == 0 || state == 2) && c == '\r'.code -> state + 1
                    state == 1 && c == '\n'.code -> 2
                    state == 3 && c == '\n'.code -> 4
                    else -> 0
                }
                if (state == 4) break
            }
            val head = headBuf.toString(Charsets.ISO_8859_1)
            val key = head.lines()
                .firstOrNull { it.lowercase().startsWith("sec-websocket-key:") }
                ?.substringAfter(":")?.trim() ?: return
            val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest((key + WS_MAGIC).toByteArray(Charsets.ISO_8859_1))
            )
            out.write(
                ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n")
                    .toByteArray(Charsets.ISO_8859_1)
            )
            out.flush()
            while (true) {
                val txt = wsReadText(inp) ?: break
                if (txt.isEmpty()) continue
                val msg = ap2pGson.fromJson(txt, JsonObject::class.java)
                when (msg.get("t")?.asString) {
                    "join" -> {
                        joinCount.incrementAndGet()
                        val rej = rejectNext.getAndSet(null)
                        if (rej != null) {
                            wsWriteText(out, """{"t":"error","code":"$rej","message":"denied"}""")
                            if (closeOnReject) return
                            continue
                        }
                        val rid = msg.get("room").asString
                        val pid = msg.get("peer").asString
                        joinedRoom = rid
                        joinedPeer = pid
                        val rm = rooms.computeIfAbsent(rid) { ConcurrentHashMap() }
                        val existing = rm.keys.toList()
                        val others = rm.values.toList()
                        rm[pid] = out
                        val pArr = existing.joinToString(",") { "\"$it\"" }
                        wsWriteText(out, """{"t":"peers","peers":[$pArr]}""")
                        others.forEach { o -> runCatching { wsWriteText(o, """{"t":"peer-joined","peer":"$pid"}""") } }
                    }
                    "signal" -> {
                        val rid = joinedRoom ?: continue
                        val pid = joinedPeer ?: continue
                        val to = msg.get("to")?.asString ?: continue
                        val target = rooms[rid]?.get(to) ?: continue
                        val pl = msg.get("payload")
                        val f = JsonObject().apply {
                            addProperty("t", "signal")
                            addProperty("from", pid)
                            add("payload", pl)
                        }
                        runCatching { wsWriteText(target, ap2pGson.toJson(f)) }
                    }
                    "ping" -> wsWriteText(out, """{"t":"pong"}""")
                    "leave" -> return
                }
            }
        } catch (_: Exception) {
        } finally {
            val rid = joinedRoom
            val pid = joinedPeer
            if (rid != null && pid != null) {
                val rm = rooms[rid]
                if (rm != null && rm.remove(pid, out)) {
                    rm.values.forEach { o -> runCatching { wsWriteText(o, """{"t":"peer-left","peer":"$pid"}""") } }
                }
            }
            runCatching { sock.close() }
        }
    }

    override fun close() {
        runCatching { server.close() }
    }
}

private suspend fun waitEvent(
    room: Room,
    stash: MutableList<RoomEvent>,
    timeoutMs: Long = 5_000L,
    pred: (RoomEvent) -> Boolean,
): RoomEvent {
    val idx = stash.indexOfFirst(pred)
    if (idx >= 0) return stash.removeAt(idx)
    return withTimeout(timeoutMs) {
        while (true) {
            val ev = room.events.receive()
            if (pred(ev)) return@withTimeout ev
            stash.add(ev)
        }
        error("unreachable")
    }
}

class ParityUpgradeTest {
    @Test
    fun streamLimitAndKeySeeds() {
        assertEquals(64L * 1024L * 1024L, DEFAULT_MAX_STREAM_BLOB_BYTES)
        val edSeed = ByteArray(32) { (it + 1).toByte() }
        val mlSeed = ByteArray(32) { (it * 7 + 3).toByte() }
        val enc = Base64.getUrlEncoder().withoutPadding()
        val id1 = HybridIdentity.fromKeySeeds(edSeed, mlSeed)
        val id2 = HybridIdentity.fromKeySeedsBase64Url(enc.encodeToString(edSeed), enc.encodeToString(mlSeed))
        try {
            assertContentEquals(id1.edPub(), id2.edPub())
            assertContentEquals(id1.mldsaPub(), id2.mldsaPub())
            assertEquals(32, id1.edPub().size)
            assertEquals(1952, id1.mldsaPub().size)
            assertFailsWith<Ap2pException> { HybridIdentity.fromKeySeeds(ByteArray(32), mlSeed) }
            assertFailsWith<Ap2pException> { HybridIdentity.fromKeySeeds(edSeed, ByteArray(32)) }
        } finally {
            id1.close()
            id2.close()
        }
    }

    @Test
    fun unicastPeerKeysTransportAndMissingPeer(): Unit = runBlocking {
        ParityRelay().use { relay ->
            val cfg = NamespaceConfig("parity-kt-room")
            val sec = RoomSecret.generate()
            val idA = HybridIdentity.generate(cfg)
            val idB = HybridIdentity.generate(cfg)
            val idC = HybridIdentity.generate(cfg)
            val ra = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, identity = idA))
            val rb = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, identity = idB))
            val rc = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, identity = idC))
            try {
                val sa = mutableListOf<RoomEvent>()
                val sb = mutableListOf<RoomEvent>()
                val sc = mutableListOf<RoomEvent>()
                val evB = waitEvent(ra, sa) { it is RoomEvent.PeerVerified && it.peerId == rb.peerId } as RoomEvent.PeerVerified
                waitEvent(ra, sa) { it is RoomEvent.PeerVerified && it.peerId == rc.peerId }
                waitEvent(ra, sa) { it is RoomEvent.PeerTransportChanged && it.peerId == rb.peerId && it.transport == PeerTransport.SIGNALING }
                waitEvent(rb, sb) { it is RoomEvent.PeerVerified && it.peerId == ra.peerId }
                waitEvent(rc, sc) { it is RoomEvent.PeerVerified && it.peerId == ra.peerId }

                assertNotNull(evB.publicKeys)
                assertContentEquals(idB.edPub(), evB.publicKeys!!.ed25519)
                assertContentEquals(idB.mldsaPub(), evB.publicKeys!!.mldsa65)
                assertContentEquals(idB.edPub(), ra.peerPublicKeys(rb.peerId)!!.ed25519)
                assertContentEquals(idB.mldsaPub(), ra.peerIdentity(rb.peerId)!!.publicKeys.mldsa65)
                assertEquals(PeerTransport.SIGNALING, ra.peerTransport(rb.peerId))

                ra.sendJsonTo(rb.peerId, mapOf("only" to "b"))
                val msgB = waitEvent(rb, sb) { it is RoomEvent.Message } as RoomEvent.Message
                assertEquals("b", msgB.payload.asJsonObject.get("only").asString)

                ra.sendBinaryTo(rb.peerId, byteArrayOf(1, 2, 3, 4))
                val binB = waitEvent(rb, sb) { it is RoomEvent.Binary } as RoomEvent.Binary
                assertContentEquals(byteArrayOf(1, 2, 3, 4), binB.data)

                assertFails {
                    waitEvent(rc, sc, timeoutMs = 250L) { it is RoomEvent.Message || it is RoomEvent.Binary }
                }

                assertFailsWith<PeerNotFoundException> { ra.sendJsonTo("0".repeat(32), mapOf("nope" to true)) }
                assertFailsWith<PeerNotFoundException> { ra.sendBinaryTo("0".repeat(32), byteArrayOf(1)) }
            } finally {
                ra.close(); rb.close(); rc.close()
                idA.close(); idB.close(); idC.close()
                sec.close(); cfg.close()
            }
        }
    }

    @Test
    fun relayErrorFatalPauseAndWake() = runBlocking {
        for (closeOnReject in listOf(true, false)) {
            ParityRelay(rejectCode = "room-full", closeOnReject = closeOnReject).use { relay ->
                val cfg = NamespaceConfig("parity-kt-wake")
                val sec = RoomSecret.generate()
                val room = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec))
                try {
                    val st = mutableListOf<RoomEvent>()
                    waitEvent(room, st) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" }
                    val re = waitEvent(room, st) { it is RoomEvent.RelayError } as RoomEvent.RelayError
                    assertEquals("room-full", re.code)
                    if (closeOnReject) {
                        waitEvent(room, st) { it is RoomEvent.WsClosed }
                    }
                    delay(250L)
                    assertEquals(1, relay.joinCount.get(), "reconnect must pause on fatal code (closeOnReject=$closeOnReject)")
                    room.wake()
                    waitEvent(room, st) {
                        it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" && it.status.activeEndpoints == 1
                    }
                    var ok = false
                    repeat(50) {
                        if (relay.joinCount.get() >= 2) { ok = true; return@repeat }
                        delay(20L)
                    }
                    assertTrue(ok, "wake must reconnect (closeOnReject=$closeOnReject)")
                } finally {
                    room.close(); sec.close(); cfg.close()
                }
            }
        }
    }

    @Test
    fun wakeCancelsStalledInFlightConnect() = runBlocking {
        ParityRelay(rejectCode = null, closeOnReject = false).use { relay ->
            val relayPort = relay.url.substringAfterLast(':').substringBefore('/').toInt()
            val stall = java.util.concurrent.atomic.AtomicBoolean(false)
            val active = java.util.concurrent.CopyOnWriteArrayList<java.net.Socket>()
            val server = java.net.ServerSocket(0, 32, java.net.InetAddress.getByName("127.0.0.1"))
            val pool = Executors.newCachedThreadPool()
            pool.submit {
                while (!server.isClosed) {
                    val c = try { server.accept() } catch (_: Exception) { break }
                    active.add(c)
                    if (stall.get()) continue
                    pool.submit {
                        val up = try { java.net.Socket("127.0.0.1", relayPort) } catch (_: Exception) {
                            runCatching { c.close() }; return@submit
                        }
                        active.add(up)
                        pool.submit { runCatching { c.getInputStream().copyTo(up.getOutputStream()) }; runCatching { up.close() } }
                        runCatching { up.getInputStream().copyTo(c.getOutputStream()) }
                        runCatching { c.close() }
                    }
                }
            }
            val cfg = NamespaceConfig("parity-kt-stall")
            val sec = RoomSecret.generate()
            val room = Room.connect(RoomOptions(wsUrl = "ws://127.0.0.1:${server.localPort}/ws", config = cfg, secret = sec))
            try {
                val st = mutableListOf<RoomEvent>()
                waitEvent(room, st) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" }
                stall.set(true)
                active.forEach { runCatching { it.close() } }
                active.clear()
                delay(900L)
                stall.set(false)
                val t0 = System.currentTimeMillis()
                room.wake()
                waitEvent(room, st, timeoutMs = 2500L) {
                    it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" && it.status.activeEndpoints == 1
                }
                assertTrue(System.currentTimeMillis() - t0 < 2500L)
            } finally {
                room.close(); sec.close(); cfg.close()
                active.forEach { runCatching { it.close() } }
                runCatching { server.close() }
                pool.shutdownNow()
            }
        }
    }

    @Test
    fun mailboxCursorsReplaySharedProviderOrigin401AndTurn() = runBlocking {
        val lock = Any()
        var mintCalls = 0
        val mintOrigins = mutableListOf<String?>()
        var validToken = "tok-1"
        val rooms = mutableMapOf<String, MutableList<Pair<Int, String>>>()
        var turnCalls = 0
        val turnOrigins = mutableListOf<String?>()

        val http = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        http.executor = Executors.newCachedThreadPool()
        http.createContext("/") { ex ->
            val path = ex.requestURI.path
            val origin = ex.requestHeaders.getFirst("Origin")
            fun send(code: Int, body: String) {
                val b = body.toByteArray(Charsets.UTF_8)
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(code, b.size.toLong())
                ex.responseBody.use { it.write(b) }
            }
            when {
                path == "/mailbox-credentials" -> {
                    Thread.sleep(40L)
                    val tok = synchronized(lock) {
                        mintCalls++
                        mintOrigins.add(origin)
                        "tok-$mintCalls".also { validToken = it }
                    }
                    send(200, """{"token":"$tok","ttl":3600}""")
                }
                path == "/turn-credentials" -> {
                    synchronized(lock) {
                        turnCalls++
                        turnOrigins.add(origin)
                    }
                    send(200, """{"urls":["stun:skip.example:3478","turns:turn.example:5349?transport=tcp"],"username":"u1","credential":"secret-turn-cred","ttl":3600}""")
                }
                path.startsWith("/mailbox/v1/rooms/") && path.endsWith("/messages") -> {
                    val expected = synchronized(lock) { "Bearer $validToken" }
                    if (ex.requestHeaders.getFirst("Authorization") != expected) {
                        send(401, """{"error":"unauthorized"}""")
                        return@createContext
                    }
                    val rid = path.split("/")[4]
                    if (ex.requestMethod == "POST") {
                        val bytes = ex.requestBody.use { it.readBytes() }
                        val seq = synchronized(lock) {
                            val list = rooms.getOrPut(rid) { mutableListOf() }
                            val next = (list.lastOrNull()?.first ?: 4) + 1
                            list.add(next to Base64.getEncoder().encodeToString(bytes))
                            next
                        }
                        send(200, """{"seq":"$seq"}""")
                        return@createContext
                    }
                    val all = synchronized(lock) { rooms[rid]?.toList() ?: emptyList() }
                    if (all.isEmpty()) {
                        send(404, """{"error":"not_found"}""")
                        return@createContext
                    }
                    val qs = (ex.requestURI.rawQuery ?: "").split("&").filter { it.isNotBlank() }.associate {
                        val p = it.split("=", limit = 2)
                        URLDecoder.decode(p[0], "UTF-8") to URLDecoder.decode(p.getOrElse(1) { "" }, "UTF-8")
                    }
                    val after = qs["after"]?.toIntOrNull() ?: 0
                    val limit = qs["limit"]?.toIntOrNull() ?: 50
                    val filtered = all.filter { it.first > after }
                    val page = filtered.take(limit)
                    val hasMore = filtered.size > limit
                    val arr = page.joinToString(",") { """{"seq":"${it.first}","payload":"${it.second}"}""" }
                    send(200, """{"messages":[$arr],"oldest_seq":"${all.first().first}","latest_seq":"${all.last().first}","has_more":$hasMore}""")
                }
                else -> send(404, """{"error":"unknown"}""")
            }
        }
        http.start()
        val baseUrl = "http://127.0.0.1:${http.address.port}"
        val cfg = NamespaceConfig("parity-kt-mbx")
        val sec = RoomSecret.generate()
        try {
            val provider = OpenMintMailboxTokenProvider(originHeader = "https://app.example")
            assertFalse(MailboxToken("top-secret", Long.MAX_VALUE).toString().contains("top-secret"))

            val clients = (1..15).map {
                MailboxClient(
                    endpoints = listOf(MailboxEndpoint(baseUrl = baseUrl, originHeader = "https://app.example", tokenProvider = provider)),
                    cfg = cfg,
                    secret = RoomSecret.generate(),
                )
            }
            clients.map { async { it.pollMessages() } }.awaitAll()
            synchronized(lock) {
                assertEquals(1, mintCalls)
                assertEquals(listOf<String?>("https://app.example"), mintOrigins)
            }
            clients.forEach { it.close() }

            val c1 = MailboxClient(
                endpoints = listOf(MailboxEndpoint(baseUrl = baseUrl, originHeader = "https://app.example", tokenProvider = provider)),
                cfg = cfg,
                secret = sec,
            )
            c1.depositJson(mapOf("n" to 1))
            c1.depositJson(mapOf("n" to 2))
            c1.depositJson(mapOf("n" to 3))

            synchronized(lock) { validToken = "rotated" }
            val envs = c1.pollMessages()
            assertEquals(listOf("5", "6", "7"), envs.map { it.seq })
            val saved = c1.exportCursorsJson()
            assertTrue(saved.isNotEmpty())

            val c2 = MailboxClient(
                endpoints = listOf(MailboxEndpoint(baseUrl = baseUrl, originHeader = "https://app.example", tokenProvider = provider)),
                cfg = cfg,
                secret = sec,
                cursorsJson = saved,
            )
            assertTrue(c2.pollMessages().isEmpty())

            val page = c2.replay(MailboxReplayOptions(bucket = envs.first().bucket, after = "4", limit = 2))
            assertEquals(listOf("5", "6"), page.items.map { it.seq })
            assertTrue(page.hasMore)
            assertFalse(page.gap)

            val gapPage = c2.replay(MailboxReplayOptions(bucket = envs.first().bucket, after = "2", limit = 10))
            assertTrue(gapPage.gap)
            assertEquals(3, gapPage.items.size)

            c1.close(); c2.close()

            val tp = TurnCredentialsProvider(baseUrl, originHeader = "https://app.example")
            val s1 = tp.servers()
            val s2 = tp.servers()
            assertEquals(1, s1.size)
            assertEquals(1, s2.size)
            assertEquals(listOf("turns:turn.example:5349?transport=tcp"), s1.first().urls)
            assertFalse(s1.first().toString().contains("secret-turn-cred"))
            assertFalse(tp.toString().contains("secret-turn-cred"))
            synchronized(lock) {
                assertEquals(1, turnCalls)
                assertEquals(listOf<String?>("https://app.example"), turnOrigins)
            }

            // Fault-tolerant envelope parsing & .onion underscore check
            assertTrue(isOnionUrl("https://bad_host.onion/ws"))
            val badEnv = toMailboxEnvelope(
                0, "b", "1",
                ap2pGson.fromJson("""{"kind":123,"ts":"not-a-number","id":{}}""", JsonObject::class.java),
            )
            assertEquals("1", badEnv.seq)
            assertEquals("msg", badEnv.kind)
        } finally {
            sec.close(); cfg.close(); http.stop(0)
        }
    }

    @Test
    fun directTrustWithdrawAndRegrantEmitsTransportEventsBothRoles(): Unit = runBlocking {
        val offerSdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
        val ansSdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
        ParityRelay().use { relay ->
            val cfg = NamespaceConfig("parity-kt-retrust")
            try {
                for (xIsOfferer in listOf(true, false)) {
                    val sec = RoomSecret.generate()
                    val idX = if (xIsOfferer) "0000000000000000000000000000001a" else "0000000000000000000000000000002b"
                    val idY = if (xIsOfferer) "0000000000000000000000000000002b" else "0000000000000000000000000000001a"
                    val hub = java.util.concurrent.ConcurrentHashMap<String, Triple<java.util.concurrent.atomic.AtomicBoolean, RtcCallbacks, java.util.concurrent.atomic.AtomicReference<Any?>>>()
                    val mk: (String) -> RtcFactory = { owner ->
                        { remote, _, _, _, cb ->
                            val closedFlag = java.util.concurrent.atomic.AtomicBoolean(false)
                            val pairedRef = java.util.concurrent.atomic.AtomicReference<Any?>(null)
                            val entry = Triple(closedFlag, cb, pairedRef)
                            hub["$owner->$remote"] = entry
                            object : RtcPeerAdapter {
                                override fun createOffer() { if (!closedFlag.get()) cb.onLocalOffer(offerSdp) }
                                override fun createAnswer(remoteSdp: String) {
                                    if (closedFlag.get()) return
                                    val peer = hub["$remote->$owner"]
                                    if (peer != null && !peer.first.get()) {
                                        pairedRef.set(peer)
                                        peer.third.set(entry)
                                    }
                                    cb.onLocalAnswer(ansSdp)
                                    Thread {
                                        Thread.sleep(20)
                                        if (!closedFlag.get()) {
                                            cb.onDcOpen()
                                            if (peer != null && hub["$remote->$owner"] === peer && !peer.first.get()) {
                                                peer.second.onDcOpen()
                                            }
                                        }
                                    }.start()
                                }
                                override fun setRemoteAnswer(remoteSdp: String) {}
                                override fun addIceCandidate(candidate: IceCandidatePayload?) {}
                                override fun sendText(text: String) {}
                                override fun sendBinary(data: ByteArray) {}
                                @Suppress("UNCHECKED_CAST")
                                override fun close() {
                                    if (!closedFlag.compareAndSet(false, true)) return
                                    hub.remove("$owner->$remote", entry)
                                    val peer = pairedRef.getAndSet(null) as? Triple<java.util.concurrent.atomic.AtomicBoolean, RtcCallbacks, java.util.concurrent.atomic.AtomicReference<Any?>>
                                    if (peer != null && !peer.first.get()) {
                                        Thread {
                                            Thread.sleep(5)
                                            if (hub["$remote->$owner"] === peer && !peer.first.get()) {
                                                peer.second.onDcClosed()
                                            }
                                        }.start()
                                    }
                                }
                            }
                        }
                    }
                    val rX = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, peerId = idX, ipPrivacy = IpPrivacyMode.TRUSTED_DIRECT, hasTurnServers = false, rtcFactory = mk(idX), allowsDirect = { _, _ -> true }))
                    val rY = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, peerId = idY, ipPrivacy = IpPrivacyMode.TRUSTED_DIRECT, hasTurnServers = false, rtcFactory = mk(idY), allowsDirect = { _, _ -> true }))
                    try {
                        val sX = mutableListOf<RoomEvent>()
                        val sY = mutableListOf<RoomEvent>()
                        waitEvent(rX, sX) { it is RoomEvent.PeerTransportChanged && it.peerId == idY && it.transport == PeerTransport.SIGNALING }
                        waitEvent(rX, sX) { it is RoomEvent.PeerTransportChanged && it.peerId == idY && it.transport == PeerTransport.DIRECT_RTC }
                        waitEvent(rY, sY) { it is RoomEvent.PeerTransportChanged && it.peerId == idX && it.transport == PeerTransport.SIGNALING }
                        waitEvent(rY, sY) { it is RoomEvent.PeerTransportChanged && it.peerId == idX && it.transport == PeerTransport.DIRECT_RTC }

                        rX.setPeerDirectTrust(idY, false)
                        waitEvent(rX, sX) { it is RoomEvent.PeerTransportChanged && it.peerId == idY && it.transport == PeerTransport.SIGNALING }
                        waitEvent(rY, sY) { it is RoomEvent.PeerTransportChanged && it.peerId == idX && it.transport == PeerTransport.SIGNALING }

                        delay(700)
                        rX.setPeerDirectTrust(idY, true)
                        waitEvent(rX, sX) { it is RoomEvent.PeerTransportChanged && it.peerId == idY && it.transport == PeerTransport.DIRECT_RTC }
                        waitEvent(rY, sY) { it is RoomEvent.PeerTransportChanged && it.peerId == idX && it.transport == PeerTransport.DIRECT_RTC }
                    } finally {
                        rX.close(); rY.close(); sec.close()
                    }
                }
            } finally {
                cfg.close()
            }
        }
    }

    @Test
    fun silentRelayWakeProbeFifoEventsAndDskeyRotation(): Unit = runBlocking {
        ParityRelay().use { relay ->
            val targetPort = java.net.URI(relay.url).port
            val blackhole = java.util.concurrent.atomic.AtomicBoolean(false)
            val fwdServer = java.net.ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
            val fwdUrl = "ws://127.0.0.1:${fwdServer.localPort}/ws"
            val fwdRunning = java.util.concurrent.atomic.AtomicBoolean(true)
            val fwdSockets = java.util.Collections.synchronizedList(mutableListOf<java.net.Socket>())
            fun cutFwd() {
                val copy = synchronized(fwdSockets) { fwdSockets.toList().also { fwdSockets.clear() } }
                copy.forEach { runCatching { it.close() } }
            }
            val acceptThread = Thread {
                while (fwdRunning.get()) {
                    val client = try { fwdServer.accept() } catch (_: Exception) { break }
                    Thread {
                        val up = try { java.net.Socket("127.0.0.1", targetPort) } catch (_: Exception) { runCatching { client.close() }; return@Thread }
                        fwdSockets.add(client)
                        fwdSockets.add(up)
                        val done = java.util.concurrent.CountDownLatch(1)
                        fun pipe(src: java.net.Socket, dst: java.net.Socket) {
                            val buf = ByteArray(4096)
                            try {
                                val ins = src.getInputStream()
                                val outs = dst.getOutputStream()
                                while (true) {
                                    val n = ins.read(buf)
                                    if (n <= 0) break
                                    if (blackhole.get()) continue
                                    outs.write(buf, 0, n)
                                    outs.flush()
                                }
                            } catch (_: Exception) {}
                            done.countDown()
                        }
                        val t1 = Thread { pipe(client, up) }.apply { isDaemon = true; start() }
                        val t2 = Thread { pipe(up, client) }.apply { isDaemon = true; start() }
                        done.await()
                        runCatching { client.close() }
                        runCatching { up.close() }
                    }.apply { isDaemon = true; start() }
                }
            }.apply { isDaemon = true; start() }
            val cfg = NamespaceConfig("parity-kt-v014")
            try {
                // 1) Silent blackholed relay detected quickly by wake() probe.
                val sec = RoomSecret.generate()
                val rA = Room.connect(RoomOptions(wsUrl = fwdUrl, config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY, pingTimeoutMs = 500L, wakeProbeTimeoutMs = 250L))
                val rB = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY))
                val sA = mutableListOf<RoomEvent>()
                val sB = mutableListOf<RoomEvent>()
                waitEvent(rA, sA) { it is RoomEvent.PeerVerified && it.peerId == rB.peerId }
                sA.clear()
                // 1a) Passive ping timeout WITHOUT wake() (pingTimeoutMs=500 => pingInterval=1000).
                blackhole.set(true)
                waitEvent(rA, sA, timeoutMs = 3500L) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "reconnecting" }
                blackhole.set(false)
                waitEvent(rA, sA) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" }
                waitEvent(rA, sA) { it is RoomEvent.PeerVerified && it.peerId == rB.peerId }
                sA.clear()
                // 1b) Active wake() probe detects silent blackhole quickly.
                blackhole.set(true)
                val t0 = System.nanoTime()
                rA.wake()
                waitEvent(rA, sA) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "reconnecting" }
                assertTrue((System.nanoTime() - t0) < 2_000_000_000L)
                blackhole.set(false)
                waitEvent(rA, sA) { it is RoomEvent.ConnectionStatusChanged && it.status.state == "joined" }
                waitEvent(rA, sA) { it is RoomEvent.PeerVerified && it.peerId == rB.peerId }
                rA.sendJsonTo(rB.peerId, mapOf("after" to "wake"))
                waitEvent(rB, sB) { it is RoomEvent.Message && it.payload.toString().contains("wake") }
                rA.close(); rB.close(); sec.close()

                // 2) Slow consumer FIFO causal ordering across disconnect + reconnect with same peerId.
                val sec2 = RoomSecret.generate()
                val fixedB = "000000000000000000000000000000bc"
                val rA2 = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec2, ipPrivacy = IpPrivacyMode.WS_ONLY))
                val rBReconn = Room.connect(RoomOptions(wsUrl = fwdUrl, config = cfg, secret = sec2, peerId = fixedB, ipPrivacy = IpPrivacyMode.WS_ONLY))
                val sBReconn = mutableListOf<RoomEvent>()
                waitEvent(rBReconn, sBReconn) { it is RoomEvent.PeerVerified && it.peerId == rA2.peerId }
                delay(50)
                rBReconn.sendJson(mapOf("seq" to 1))
                rBReconn.sendJson(mapOf("seq" to 2))
                delay(150)
                cutFwd()
                delay(100)
                sBReconn.clear()
                rBReconn.wake()
                waitEvent(rBReconn, sBReconn) { it is RoomEvent.PeerVerified && it.peerId == rA2.peerId }
                delay(50)
                rBReconn.sendJson(mapOf("seq" to 3))
                delay(200)
                val order = mutableListOf<String>()
                while (true) {
                    val ev = withTimeoutOrNull(120) { rA2.events.receive() } ?: break
                    when {
                        ev is RoomEvent.PeerVerified && ev.peerId == fixedB -> order.add("V")
                        ev is RoomEvent.PeerLeft && ev.peerId == fixedB -> order.add("L")
                        ev is RoomEvent.Message -> {
                            val s = ev.payload.toString()
                            when {
                                s.contains("1") -> order.add("M1")
                                s.contains("2") -> order.add("M2")
                                s.contains("3") -> order.add("M3")
                            }
                        }
                    }
                }
                assertEquals(listOf("V", "M1", "M2", "L", "V", "M3"), order)
                rA2.close(); rBReconn.close(); sec2.close()

                // 3) dskey rotation over DataChannel with skey_rotate_frames = 2 delivers 8/8 binary frames.
                val offerSdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
                val ansSdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
                val sec3 = RoomSecret.generate()
                val idA = "000000000000000000000000000000ac"; val idB = "000000000000000000000000000000bc"
                val hub = java.util.concurrent.ConcurrentHashMap<String, Pair<RtcCallbacks, java.util.concurrent.atomic.AtomicReference<RtcCallbacks?>>>()
                val mk: (String) -> RtcFactory = { owner ->
                    { remote, _, _, _, cb ->
                        val paired = java.util.concurrent.atomic.AtomicReference<RtcCallbacks?>(null)
                        val entry = cb to paired
                        hub["$owner->$remote"] = entry
                        object : RtcPeerAdapter {
                            override fun createOffer() { cb.onLocalOffer(offerSdp) }
                            override fun createAnswer(remoteSdp: String) {
                                val peer = hub["$remote->$owner"]
                                if (peer != null) { paired.set(peer.first); peer.second.set(cb) }
                                cb.onLocalAnswer(ansSdp)
                                Thread { Thread.sleep(20); cb.onDcOpen(); peer?.first?.onDcOpen() }.start()
                            }
                            override fun setRemoteAnswer(remoteSdp: String) {}
                            override fun addIceCandidate(candidate: IceCandidatePayload?) {}
                            override fun sendText(text: String) { paired.get()?.onDcText(text) }
                            override fun sendBinary(data: ByteArray) { paired.get()?.onDcBinary(data) }
                            override fun close() {}
                        }
                    }
                }
                val rA3 = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec3, peerId = idA, ipPrivacy = IpPrivacyMode.TRUSTED_DIRECT, limitsJson = """{"skey_rotate_frames":2}""", rtcFactory = mk(idA), allowsDirect = { _, _ -> true }))
                val rB3 = Room.connect(RoomOptions(wsUrl = relay.url, config = cfg, secret = sec3, peerId = idB, ipPrivacy = IpPrivacyMode.TRUSTED_DIRECT, limitsJson = """{"skey_rotate_frames":2}""", rtcFactory = mk(idB), allowsDirect = { _, _ -> true }))
                val sA3 = mutableListOf<RoomEvent>(); val sB3 = mutableListOf<RoomEvent>()
                waitEvent(rA3, sA3) { it is RoomEvent.PeerTransportChanged && it.transport == PeerTransport.DIRECT_RTC }
                waitEvent(rB3, sB3) { it is RoomEvent.PeerTransportChanged && it.transport == PeerTransport.DIRECT_RTC }
                for (i in 0 until 8) rA3.sendBinaryTo(idB, ByteArray(10) { i.toByte() })
                val got = mutableListOf<Int>()
                while (got.size < 8) {
                    val ev = waitEvent(rB3, sB3) { it is RoomEvent.Binary } as RoomEvent.Binary
                    got.add(ev.data[0].toInt() and 0xff)
                }
                assertEquals((0 until 8).toList(), got)
                rA3.close(); rB3.close(); sec3.close()
            } finally {
                fwdRunning.set(false)
                runCatching { fwdServer.close() }
                cfg.close()
            }
        }
    }

    @Test
    fun zombieRelayReconnectAndSlowActiveWake(): Unit = runBlocking {
        ParityRelay().use { relay ->
            val targetPort = relay.url.substringAfterLast(':').substringBefore('/').toInt()
            fun startFwd(): Triple<String, Triple<java.util.concurrent.atomic.AtomicBoolean, java.util.concurrent.atomic.AtomicInteger, () -> Unit>, java.net.ServerSocket> {
                val srv = java.net.ServerSocket(0, 16, java.net.InetAddress.getByName("127.0.0.1"))
                val running = java.util.concurrent.atomic.AtomicBoolean(true)
                val bhFirst = java.util.concurrent.atomic.AtomicBoolean(false)
                val throttleBps = java.util.concurrent.atomic.AtomicInteger(0)
                val conns = java.util.concurrent.CopyOnWriteArrayList<java.net.Socket>()
                val connId = java.util.concurrent.atomic.AtomicInteger(0)
                Thread {
                    while (running.get()) {
                        val client = try { srv.accept() } catch (_: Exception) { break }
                        val cid = connId.incrementAndGet()
                        Thread {
                            val up = try { java.net.Socket("127.0.0.1", targetPort) } catch (_: Exception) {
                                runCatching { client.close() }; return@Thread
                            }
                            conns.add(client); conns.add(up)
                            fun pump(src: java.net.Socket, dst: java.net.Socket, throttle: Boolean) {
                                val buf = ByteArray(4096)
                                try {
                                    val inp = src.getInputStream()
                                    val out = dst.getOutputStream()
                                    while (running.get()) {
                                        val n = inp.read(buf)
                                        if (n <= 0) break
                                        if (cid == 1 && bhFirst.get()) continue
                                        val bps = if (throttle) throttleBps.get() else 0
                                        var off = 0
                                        while (off < n) {
                                            val step = if (bps > 0) minOf(2048, n - off) else (n - off)
                                            out.write(buf, off, step)
                                            out.flush()
                                            off += step
                                            if (bps > 0) {
                                                val ms = maxOf(1L, (step.toLong() * 1000L) / bps.toLong())
                                                Thread.sleep(ms)
                                            }
                                        }
                                    }
                                } catch (_: Exception) {}
                            }
                            Thread { pump(client, up, true) }.apply { isDaemon = true; start() }
                            Thread { pump(up, client, false) }.apply { isDaemon = true; start() }
                        }.apply { isDaemon = true; start() }
                    }
                }.apply { isDaemon = true; start() }
                val closeFn = {
                    running.set(false)
                    runCatching { srv.close() }
                    conns.forEach { runCatching { it.close() } }
                    Unit
                }
                return Triple("ws://127.0.0.1:${srv.localPort}/ws", Triple(bhFirst, throttleBps, closeFn), srv)
            }

            val cfg = NamespaceConfig("parity-kt-v015")
            val (zUrl, zCtrl, _) = startFwd()
            val (sUrl, sCtrl, _) = startFwd()
            try {
                // A) Zombie-relay silent loss: conn #1 blackholed WITHOUT closing either TCP half.
                val secA = RoomSecret.generate()
                val fixedA = "000000000000000000000000000000aa"
                val idA = HybridIdentity.fromSeed(ByteArray(32) { 0x31 }, cfg)
                val idB = HybridIdentity.fromSeed(ByteArray(32) { 0x42 }, cfg)
                val rA = Room.connect(RoomOptions(
                    wsUrl = zUrl, config = cfg, secret = secA, peerId = fixedA, identity = idA,
                    ipPrivacy = IpPrivacyMode.WS_ONLY, pingTimeoutMs = 10_000L, wakeProbeTimeoutMs = 400L,
                ))
                val rB = Room.connect(RoomOptions(
                    wsUrl = relay.url, config = cfg, secret = secA, identity = idB, ipPrivacy = IpPrivacyMode.WS_ONLY,
                ))
                val sA = mutableListOf<RoomEvent>(); val sB = mutableListOf<RoomEvent>()
                waitEvent(rA, sA) { it is RoomEvent.PeerVerified && it.peerId == rB.peerId }
                waitEvent(rB, sB) { it is RoomEvent.PeerVerified && it.peerId == fixedA }
                sA.clear(); sB.clear()
                zCtrl.first.set(true)
                rA.wake()
                waitEvent(rB, sB, timeoutMs = 5000L) { it is RoomEvent.PeerLeft && it.peerId == fixedA }
                waitEvent(rB, sB, timeoutMs = 5000L) { it is RoomEvent.PeerVerified && it.peerId == fixedA }
                waitEvent(rA, sA, timeoutMs = 5000L) { it is RoomEvent.PeerVerified && it.peerId == rB.peerId }
                rA.sendJsonTo(rB.peerId, mapOf("dir" to "a->b"))
                rB.sendJsonTo(fixedA, mapOf("dir" to "b->a"))
                waitEvent(rB, sB) { it is RoomEvent.Message && it.payload.toString().contains("a->b") }
                waitEvent(rA, sA) { it is RoomEvent.Message && it.payload.toString().contains("b->a") }
                rA.close(); rB.close(); secA.close()

                // B) Slow active link (~125 KB/s): queueing 20 x 30 KB binary frames + wake() must NOT drop.
                val secB = RoomSecret.generate()
                val srA = Room.connect(RoomOptions(
                    wsUrl = sUrl, config = cfg, secret = secB,
                    ipPrivacy = IpPrivacyMode.WS_ONLY, pingTimeoutMs = 10_000L, wakeProbeTimeoutMs = 1200L,
                ))
                val srB = Room.connect(RoomOptions(
                    wsUrl = relay.url, config = cfg, secret = secB, ipPrivacy = IpPrivacyMode.WS_ONLY,
                ))
                val ssA = mutableListOf<RoomEvent>(); val ssB = mutableListOf<RoomEvent>()
                waitEvent(srA, ssA) { it is RoomEvent.PeerVerified && it.peerId == srB.peerId }
                waitEvent(srB, ssB) { it is RoomEvent.PeerVerified && it.peerId == srA.peerId }
                sCtrl.second.set(125_000)
                val dropped = java.util.concurrent.atomic.AtomicBoolean(false)
                val watcher = launch {
                    for (ev in srA.events) {
                        if (ev is RoomEvent.ConnectionStatusChanged && ev.status.state == "reconnecting") {
                            dropped.set(true)
                        }
                    }
                }
                for (i in 0 until 20) {
                    srA.sendBinaryTo(srB.peerId, ByteArray(30_000) { i.toByte() })
                }
                delay(350)
                srA.wake()
                val seen = mutableSetOf<Int>()
                val dl = System.nanoTime() + 20_000_000_000L
                while (seen.size < 20 && System.nanoTime() < dl) {
                    val ev = withTimeoutOrNull(2000L) { srB.events.receive() } ?: continue
                    if (ev is RoomEvent.Binary && ev.data.size == 30_000) {
                        seen.add(ev.data[0].toInt() and 0xff)
                    }
                }
                watcher.cancel()
                assertFalse(dropped.get(), "wake() must NOT drop an active slow socket")
                assertEquals(20, seen.size, "all 20/20 30KB binary messages must arrive")
                srA.close(); srB.close(); secB.close()
            } finally {
                zCtrl.third(); sCtrl.third()
                cfg.close()
            }
        }
    }
}
