package ap2p

import com.google.gson.JsonObject
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread
import kotlin.test.*

private const val WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

private class MockRelay : AutoCloseable {
    private val ss = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
    val url = "ws://127.0.0.1:${ss.localPort}/ws"
    private val rooms = ConcurrentHashMap<String, ConcurrentHashMap<String, Socket>>()
    private val allSockets = CopyOnWriteArrayList<Socket>()

    init {
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val c = try { ss.accept() } catch (_: Exception) { break }
                allSockets.add(c)
                thread(isDaemon = true) { handle(c) }
            }
        }
    }

    private fun sendText(s: Socket, text: String) {
        synchronized(s) {
            val out = BufferedOutputStream(s.getOutputStream())
            val b = text.toByteArray(Charsets.UTF_8)
            out.write(0x81)
            when {
                b.size < 126 -> out.write(b.size)
                b.size < 65536 -> {
                    out.write(126)
                    out.write((b.size shr 8) and 0xff)
                    out.write(b.size and 0xff)
                }
                else -> error("frame too big")
            }
            out.write(b)
            out.flush()
        }
    }

    private fun readText(inp: DataInputStream): String? {
        val b0 = try { inp.readUnsignedByte() } catch (_: Exception) { return null }
        val op = b0 and 0x0f
        if (op == 0x8) return null
        val b1 = inp.readUnsignedByte()
        val masked = (b1 and 0x80) != 0
        var len = b1 and 0x7f
        if (len == 126) len = inp.readUnsignedShort()
        else if (len == 127) len = inp.readLong().toInt()
        val mask = if (masked) ByteArray(4).also { inp.readFully(it) } else ByteArray(0)
        val data = ByteArray(len).also { inp.readFully(it) }
        if (masked) {
            for (i in data.indices) data[i] = (data[i].toInt() xor mask[i and 3].toInt()).toByte()
        }
        return data.toString(Charsets.UTF_8)
    }

    private fun handle(s: Socket) {
        var joined: Pair<String, String>? = null
        try {
            val inp = DataInputStream(BufferedInputStream(s.getInputStream()))
            val reqBuf = StringBuilder()
            while (true) {
                val b = inp.read()
                if (b < 0) return
                reqBuf.append(b.toChar())
                if (reqBuf.endsWith("\r\n\r\n")) break
            }
            val key = reqBuf.toString().lines()
                .firstOrNull { it.lowercase().startsWith("sec-websocket-key:") }
                ?.substringAfter(":")?.trim() ?: return
            val accept = Base64.getEncoder().encodeToString(
                MessageDigest.getInstance("SHA-1").digest((key + WS_MAGIC).toByteArray(Charsets.UTF_8))
            )
            s.getOutputStream().write(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n".toByteArray()
            )
            s.getOutputStream().flush()
            while (true) {
                val txt = readText(inp) ?: break
                val obj = try { ap2pGson.fromJson(txt, JsonObject::class.java) } catch (_: Exception) { continue }
                when (obj.get("t")?.asString) {
                    "join" -> {
                        val rm = obj.get("room").asString
                        val pr = obj.get("peer").asString
                        val map = rooms.computeIfAbsent(rm) { ConcurrentHashMap() }
                        val existing = map.keys.toList()
                        map.values.forEach { runCatching { sendText(it, ap2pGson.toJson(mapOf("t" to "peer-joined", "peer" to pr))) } }
                        map[pr] = s
                        joined = rm to pr
                        sendText(s, ap2pGson.toJson(mapOf("t" to "peers", "peers" to existing)))
                    }
                    "signal" -> {
                        val (rm, from) = joined ?: continue
                        val to = obj.get("to").asString
                        val target = rooms[rm]?.get(to) ?: continue
                        val out = JsonObject().apply {
                            addProperty("t", "signal")
                            addProperty("from", from)
                            add("payload", obj.get("payload"))
                        }
                        runCatching { sendText(target, ap2pGson.toJson(out)) }
                    }
                    "leave" -> break
                }
            }
        } catch (_: Exception) {
        } finally {
            joined?.let { (rm, pr) ->
                val map = rooms[rm]
                map?.remove(pr)
                map?.values?.forEach { runCatching { sendText(it, ap2pGson.toJson(mapOf("t" to "peer-left", "peer" to pr))) } }
            }
            allSockets.remove(s)
            runCatching { s.close() }
        }
    }

    override fun close() {
        runCatching { ss.close() }
        allSockets.forEach { runCatching { it.close() } }
        allSockets.clear()
    }
}

private class MockMailbox(startSeq: Long) : AutoCloseable {
    private val ss = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
    val url = "http://127.0.0.1:${ss.localPort}"
    val online = AtomicBoolean(true)
    private val seq = AtomicLong(startSeq)
    private val store = ConcurrentHashMap<String, CopyOnWriteArrayList<Pair<Long, ByteArray>>>()

    init {
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val c = try { ss.accept() } catch (_: Exception) { break }
                thread(isDaemon = true) { handle(c) }
            }
        }
    }

    private fun handle(s: Socket) {
        s.use { sock ->
            if (!online.get()) {
                sock.getOutputStream().write("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                return
            }
            val inp = BufferedInputStream(sock.getInputStream())
            val headBytes = mutableListOf<Byte>()
            while (headBytes.size < 65536) {
                val b = inp.read()
                if (b < 0) return
                headBytes.add(b.toByte())
                val n = headBytes.size
                if (n >= 4 && headBytes[n - 4] == 13.toByte() && headBytes[n - 3] == 10.toByte() && headBytes[n - 2] == 13.toByte() && headBytes[n - 1] == 10.toByte()) break
            }
            val head = headBytes.toByteArray().toString(Charsets.UTF_8)
            val lines = head.split("\r\n")
            val parts = lines.first().split(" ")
            val method = parts[0]
            val target = parts[1]
            val cl = lines.firstOrNull { it.lowercase().startsWith("content-length:") }?.substringAfter(":")?.trim()?.toIntOrNull() ?: 0
            val body = ByteArray(cl)
            var off = 0
            while (off < cl) {
                val n = inp.read(body, off, cl - off)
                if (n <= 0) break
                off += n
            }
            val (status, respBody) = when {
                method == "GET" && target == "/mailbox-credentials" ->
                    "200 OK" to """{"token":"tok-mock","ttl":3600}"""
                method == "POST" && target.startsWith("/mailbox/v1/rooms/") -> {
                    val rm = target.split("/")[4]
                    val cur = seq.getAndIncrement()
                    store.computeIfAbsent(rm) { CopyOnWriteArrayList() }.add(cur to body)
                    "201 Created" to """{"seq":"$cur"}"""
                }
                method == "GET" && target.startsWith("/mailbox/v1/rooms/") -> {
                    val path = target.substringBefore("?")
                    val query = target.substringAfter("?", "")
                    val rm = path.split("/")[4]
                    val after = query.split("&").firstOrNull { it.startsWith("after=") }?.substringAfter("=")?.toLongOrNull() ?: 0L
                    val list = store[rm].orEmpty()
                    val oldest = list.firstOrNull()?.first?.toString() ?: "0"
                    val msgs = list.filter { it.first > after }.map {
                        mapOf("seq" to it.first.toString(), "payload" to Base64.getEncoder().encodeToString(it.second))
                    }
                    "200 OK" to ap2pGson.toJson(mapOf("oldest_seq" to oldest, "messages" to msgs))
                }
                else -> "404 Not Found" to "{}"
            }
            val rb = respBody.toByteArray(Charsets.UTF_8)
            sock.getOutputStream().write(
                ("HTTP/1.1 $status\r\nContent-Type: application/json\r\nContent-Length: ${rb.size}\r\nConnection: close\r\n\r\n").toByteArray() + rb
            )
            sock.getOutputStream().flush()
        }
    }

    override fun close() {
        runCatching { ss.close() }
    }
}

class MultihomeTest {
    @Test
    fun multiInviteFragmentRoundtrip() {
        val sec = RoomSecret.generate()
        val eps = listOf("wss://op1.example/ws", "ws://examplehiddenserviceaddress.onion/ws")
        val frag = encodeMultiInviteFragment(sec, eps, "r")
        val parsed = parseMultiInviteFragment(frag, "r")
        assertNotNull(parsed)
        assertEquals(sec.toBase64Url(), parsed.secret.toBase64Url())
        assertEquals(eps, parsed.endpoints)
        assertEquals(sec.toBase64Url(), parseInviteFragment(frag, "r")?.toBase64Url())
        parsed.secret.close()
        sec.close()
    }

    @Test
    fun roomStripingFailoverAndDedup() = runBlocking {
        val cfg = NamespaceConfig("org.example.kt-multi/v1")
        val sec = RoomSecret.generate()
        assertFailsWith<Ap2pException> {
            Room.connect(
                RoomOptions(
                    endpoints = listOf(
                        RoomEndpoint("ws://127.0.0.1:1/ws"),
                        RoomEndpoint("ws://hidden.example.invalid/ws", proxy = ProxyConfig("socks5://127.0.0.1:9050")),
                    ),
                    config = cfg,
                    secret = sec,
                )
            )
        }
        val r1 = MockRelay()
        val r2 = MockRelay()
        val ra = Room.connect(RoomOptions(endpoints = listOf(RoomEndpoint(r1.url), RoomEndpoint(r2.url)), config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY))
        val rb = Room.connect(RoomOptions(endpoints = listOf(RoomEndpoint(r1.url), RoomEndpoint(r2.url)), config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY))
        val rc = Room.connect(RoomOptions(wsUrl = r2.url, config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY))

        var tries = 0
        while (tries < 100 && !(ra.verifiedPeers().contains(rb.peerId) && ra.verifiedPeers().contains(rc.peerId) && rb.verifiedPeers().contains(ra.peerId) && rc.verifiedPeers().contains(ra.peerId))) {
            kotlinx.coroutines.delay(25)
            tries++
        }
        assertTrue(ra.verifiedPeers().contains(rb.peerId))
        assertTrue(ra.verifiedPeers().contains(rc.peerId))

        ra.sendJson(mapOf("hello" to "striped"))
        var bCount = 0
        while (true) {
            val ev = withTimeoutOrNull(350) { rb.events.receive() } ?: break
            if (ev is RoomEvent.Message && ev.payload.toString().contains("striped")) bCount++
        }
        assertEquals(1, bCount)

        var cGot = false
        for (i in 0 until 15) {
            val ev = withTimeoutOrNull(200) { rc.events.receive() } ?: break
            if (ev is RoomEvent.Message && ev.payload.toString().contains("striped")) {
                cGot = true
                break
            }
        }
        assertTrue(cGot)

        r1.close()
        kotlinx.coroutines.delay(150)
        rb.sendJson(mapOf("after" to 1))
        var aGotAfter = false
        for (i in 0 until 20) {
            val ev = withTimeoutOrNull(200) { ra.events.receive() } ?: continue
            assertFalse(ev is RoomEvent.WsClosed, "unexpected WsClosed while r2 is alive")
            if (ev is RoomEvent.Message && ev.payload.toString().contains("after")) {
                aGotAfter = true
                break
            }
        }
        assertTrue(aGotAfter)

        rc.close()
        rb.close()
        ra.close()
        r2.close()
        sec.close()
        cfg.close()
    }

    @Test
    fun mailboxStripingSkewedClocksAndFailover() = runBlocking {
        val cfg = NamespaceConfig("org.example.kt-multi-mbx/v1")
        val sec = RoomSecret.generate()
        MockMailbox(5_000_000L).use { m1 ->
            MockMailbox(1L).use { m2 ->
                val senderBoth = MailboxClient(listOf(MailboxEndpoint(m1.url), MailboxEndpoint(m2.url)), cfg, sec, MailboxRotation(mode = "static"))
                val senderM2 = MailboxClient(m2.url, cfg, sec, MailboxRotation(mode = "static"))
                val reader = MailboxClient(listOf(MailboxEndpoint(m1.url), MailboxEndpoint(m2.url)), cfg, sec, MailboxRotation(mode = "static"))

                senderBoth.depositJson(mapOf("msg" to "shared"))
                val p1 = reader.poll()
                assertEquals(1, p1.size)
                assertTrue(p1[0].toString().contains("shared"))

                senderM2.depositJson(mapOf("msg" to "m2-only"))
                val p2 = reader.poll()
                assertEquals(1, p2.size)
                assertTrue(p2[0].toString().contains("m2-only"))

                m1.online.set(false)
                senderBoth.depositJson(mapOf("msg" to "failover"))
                val p3 = reader.poll()
                assertEquals(1, p3.size)
                assertTrue(p3[0].toString().contains("failover"))

                senderBoth.close()
                senderM2.close()
                reader.close()
            }
        }
        sec.close()
        cfg.close()
    }

    @Test
    fun coverTrafficEmitsChaffWithZeroSpuriousEvents() = runBlocking {
        val sigCount = AtomicLong(0L)
        val ss = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
        val url = "ws://127.0.0.1:${ss.localPort}/ws"
        val rooms = ConcurrentHashMap<String, ConcurrentHashMap<String, Socket>>()
        val allSockets = CopyOnWriteArrayList<Socket>()
        thread(isDaemon = true) {
            while (!ss.isClosed) {
                val c = try { ss.accept() } catch (_: Exception) { break }
                allSockets.add(c)
                thread(isDaemon = true) {
                    var joined: Pair<String, String>? = null
                    try {
                        val inp = DataInputStream(BufferedInputStream(c.getInputStream()))
                        val reqBuf = StringBuilder()
                        while (true) {
                            val b = inp.read()
                            if (b < 0) return@thread
                            reqBuf.append(b.toChar())
                            if (reqBuf.endsWith("\r\n\r\n")) break
                        }
                        val key = reqBuf.toString().lines()
                            .firstOrNull { it.lowercase().startsWith("sec-websocket-key:") }
                            ?.substringAfter(":")?.trim() ?: return@thread
                        val accept = Base64.getEncoder().encodeToString(
                            MessageDigest.getInstance("SHA-1").digest((key + WS_MAGIC).toByteArray(Charsets.UTF_8))
                        )
                        c.getOutputStream().write(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n".toByteArray()
                        )
                        c.getOutputStream().flush()
                        fun sendTxt(s: Socket, txt: String) {
                            synchronized(s) {
                                val out = BufferedOutputStream(s.getOutputStream())
                                val b = txt.toByteArray(Charsets.UTF_8)
                                out.write(0x81)
                                if (b.size < 126) out.write(b.size)
                                else {
                                    out.write(126)
                                    out.write((b.size shr 8) and 0xff)
                                    out.write(b.size and 0xff)
                                }
                                out.write(b)
                                out.flush()
                            }
                        }
                        while (true) {
                            val b0 = try { inp.readUnsignedByte() } catch (_: Exception) { break }
                            if ((b0 and 0x0f) == 0x8) break
                            val b1 = inp.readUnsignedByte()
                            val masked = (b1 and 0x80) != 0
                            var len = b1 and 0x7f
                            if (len == 126) len = inp.readUnsignedShort()
                            else if (len == 127) len = inp.readLong().toInt()
                            val mask = if (masked) ByteArray(4).also { inp.readFully(it) } else ByteArray(0)
                            val data = ByteArray(len).also { inp.readFully(it) }
                            if (masked) for (i in data.indices) data[i] = (data[i].toInt() xor mask[i and 3].toInt()).toByte()
                            val obj = try { ap2pGson.fromJson(data.toString(Charsets.UTF_8), JsonObject::class.java) } catch (_: Exception) { continue }
                            when (obj.get("t")?.asString) {
                                "join" -> {
                                    val rm = obj.get("room").asString
                                    val pr = obj.get("peer").asString
                                    val map = rooms.computeIfAbsent(rm) { ConcurrentHashMap() }
                                    val existing = map.keys.toList()
                                    map.values.forEach { runCatching { sendTxt(it, ap2pGson.toJson(mapOf("t" to "peer-joined", "peer" to pr))) } }
                                    map[pr] = c
                                    joined = rm to pr
                                    sendTxt(c, ap2pGson.toJson(mapOf("t" to "peers", "peers" to existing)))
                                }
                                "signal" -> {
                                    sigCount.incrementAndGet()
                                    val (rm, from) = joined ?: continue
                                    val target = rooms[rm]?.get(obj.get("to").asString) ?: continue
                                    val out = JsonObject().apply {
                                        addProperty("t", "signal")
                                        addProperty("from", from)
                                        add("payload", obj.get("payload"))
                                    }
                                    runCatching { sendTxt(target, ap2pGson.toJson(out)) }
                                }
                                "leave" -> break
                            }
                        }
                    } finally {
                        joined?.let { (rm, pr) -> rooms[rm]?.remove(pr) }
                        runCatching { c.close() }
                    }
                }
            }
        }
        try {
            val cfg = NamespaceConfig("org.example.kt-cover/v1")
            val sec = RoomSecret.generate()
            val ra = Room.connect(
                RoomOptions(
                    wsUrl = url,
                    config = cfg,
                    secret = sec,
                    ipPrivacy = IpPrivacyMode.WS_ONLY,
                    coverTraffic = CoverTrafficConfig(
                        enabled = true,
                        schedule = CoverSchedule.STEADY,
                        intervalMs = 100L,
                        jitterMs = 0L,
                        minPadBytes = 256,
                        maxPadBytes = 512,
                    ),
                )
            )
            val rb = Room.connect(
                RoomOptions(wsUrl = url, config = cfg, secret = sec, ipPrivacy = IpPrivacyMode.WS_ONLY)
            )
            kotlinx.coroutines.delay(650L)
            assertTrue(sigCount.get() >= 6L, "expected >=6 signals with cover traffic, got ${sigCount.get()}")
            ra.sendJson(mapOf("real" to "kt-ok"))
            var gotReal = false
            for (i in 0 until 12) {
                val ev = withTimeoutOrNull(1000L) { rb.events.receive() } ?: break
                assertFalse(ev is RoomEvent.Binary, "unexpected binary from chaff")
                if (ev is RoomEvent.Message) {
                    assertTrue(ev.payload.toString().contains("kt-ok"))
                    gotReal = true
                    break
                }
            }
            assertTrue(gotReal, "peer did not receive real message after chaff")
            ra.close()
            rb.close()
            sec.close()
            cfg.close()
        } finally {
            allSockets.forEach { runCatching { it.close() } }
            runCatching { ss.close() }
        }
    }
}
