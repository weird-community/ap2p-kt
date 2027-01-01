package ap2p

import com.google.gson.JsonObject
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
}
