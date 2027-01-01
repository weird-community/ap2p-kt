package ap2p

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class AdaptiveTest {
    private val b32 = "abcdefghijklmnopqrstuvwxyz234567"

    private fun encVarint(n: Int, out: ByteArrayOutputStream) {
        var v = n
        do {
            var b = v and 0x7f
            v = v ushr 7
            if (v != 0) b = b or 0x80
            out.write(b)
        } while (v != 0)
    }

    private fun decVarint(buf: ByteArray, off: IntArray): Int {
        var value = 0
        var shift = 0
        while (true) {
            val b = buf[off[0]++].toInt() and 0xff
            value = value or ((b and 0x7f) shl shift)
            if ((b and 0x80) == 0) return value
            shift += 7
        }
    }

    private fun b32Enc(bytes: ByteArray): String {
        val sb = StringBuilder("b")
        var bits = 0
        var value = 0
        for (byte in bytes) {
            value = (value shl 8) or (byte.toInt() and 0xff)
            bits += 8
            while (bits >= 5) {
                sb.append(b32[(value ushr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) sb.append(b32[(value shl (5 - bits)) and 31])
        return sb.toString()
    }

    private fun b32Dec(s: String): ByteArray {
        val raw = if (s.startsWith("b")) s.substring(1) else s
        val out = ByteArrayOutputStream()
        var bits = 0
        var value = 0
        for (ch in raw) {
            value = (value shl 5) or b32.indexOf(ch)
            bits += 5
            if (bits >= 8) {
                out.write((value ushr (bits - 8)) and 0xff)
                bits -= 8
            }
        }
        return out.toByteArray()
    }

    private fun packCar(rootCid: String, blks: List<Pair<String, ByteArray>>): ByteArray {
        val hdr = ByteArrayOutputStream()
        hdr.write(byteArrayOf(0xa2.toByte(), 0x65, 'r'.code.toByte(), 'o'.code.toByte(), 'o'.code.toByte(), 't'.code.toByte(), 's'.code.toByte(), 0x81.toByte(), 0xd8.toByte(), 42, 0x58, 37, 0x00))
        hdr.write(b32Dec(rootCid))
        hdr.write(byteArrayOf(0x67, 'v'.code.toByte(), 'e'.code.toByte(), 'r'.code.toByte(), 's'.code.toByte(), 'i'.code.toByte(), 'o'.code.toByte(), 'n'.code.toByte(), 0x01))
        val hdrBytes = hdr.toByteArray()
        val out = ByteArrayOutputStream()
        encVarint(hdrBytes.size, out)
        out.write(hdrBytes)
        for ((cid, data) in blks) {
            val cb = b32Dec(cid)
            encVarint(cb.size + data.size, out)
            out.write(cb)
            out.write(data)
        }
        return out.toByteArray()
    }

    private fun unpackCar(buf: ByteArray): Pair<String, List<Pair<String, ByteArray>>> {
        val off = intArrayOf(0)
        val hlen = decVarint(buf, off)
        val root = b32Enc(buf.copyOfRange(off[0] + 13, off[0] + 49))
        off[0] += hlen
        val blks = mutableListOf<Pair<String, ByteArray>>()
        while (off[0] < buf.size) {
            val slen = decVarint(buf, off)
            val cid = b32Enc(buf.copyOfRange(off[0], off[0] + 36))
            val data = buf.copyOfRange(off[0] + 36, off[0] + slen)
            off[0] += slen
            blks.add(cid to data)
        }
        return root to blks
    }

    @Test
    fun adaptivePinsCrossModeFallbackAndRepair() = runBlocking {
        val blocks = ConcurrentHashMap<String, ByteArray>()
        val pins = ConcurrentHashMap<String, List<String>>()
        val forceCarPost = AtomicInteger(0)
        val forceCarGet = AtomicInteger(0)
        val force409 = AtomicBoolean(false)
        val dropMissingOnce = AtomicBoolean(false)
        val tamperCid = java.util.concurrent.atomic.AtomicReference("")
        val headProbes = AtomicInteger(0)
        val carPosts = AtomicInteger(0)
        val carGets = AtomicInteger(0)
        val commits = AtomicInteger(0)

        val srv = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        srv.executor = Executors.newCachedThreadPool()
        srv.createContext("/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            val body = ex.requestBody.readBytes()
            try {
                when {
                    method == "POST" && path == "/pins/v1/car" -> {
                        carPosts.incrementAndGet()
                        val fc = forceCarPost.get()
                        if (fc != 0) {
                            val r = """{"error":"car_too_large"}""".toByteArray()
                            ex.sendResponseHeaders(fc, r.size.toLong()); ex.responseBody.write(r)
                        } else {
                            val (root, bs) = unpackCar(body)
                            for ((c, d) in bs) blocks[c] = d
                            pins[root] = bs.map { it.first }
                            val r = """{"cid":"$root"}""".toByteArray()
                            ex.sendResponseHeaders(201, r.size.toLong()); ex.responseBody.write(r)
                        }
                    }
                    method == "GET" && path.startsWith("/pins/v1/car/") -> {
                        carGets.incrementAndGet()
                        val fc = forceCarGet.get()
                        if (fc != 0) {
                            val r = """{"error":"car_too_large"}""".toByteArray()
                            ex.sendResponseHeaders(fc, r.size.toLong()); ex.responseBody.write(r)
                        } else {
                            val cid = path.removePrefix("/pins/v1/car/")
                            val refs = pins[cid]
                            if (refs == null) ex.sendResponseHeaders(404, -1)
                            else {
                                val car = packCar(cid, refs.map { it to blocks[it]!! })
                                ex.sendResponseHeaders(200, car.size.toLong()); ex.responseBody.write(car)
                            }
                        }
                    }
                    method == "HEAD" && path.startsWith("/pins/v1/blocks/") -> {
                        headProbes.incrementAndGet()
                        val cid = path.removePrefix("/pins/v1/blocks/")
                        ex.sendResponseHeaders(if (blocks.containsKey(cid)) 200 else 404, -1)
                    }
                    method == "PUT" && path.startsWith("/pins/v1/blocks/") -> {
                        val cid = path.removePrefix("/pins/v1/blocks/")
                        blocks[cid] = body
                        val r = """{"cid":"$cid"}""".toByteArray()
                        ex.sendResponseHeaders(201, r.size.toLong()); ex.responseBody.write(r)
                    }
                    method == "GET" && path.startsWith("/pins/v1/blocks/") -> {
                        val cid = path.removePrefix("/pins/v1/blocks/")
                        val d = blocks[cid]
                        if (d == null) ex.sendResponseHeaders(404, -1)
                        else {
                            val out = d.copyOf()
                            if (tamperCid.get().isNotEmpty() && cid == tamperCid.get()) out[out.lastIndex] = (out[out.lastIndex].toInt() xor 1).toByte()
                            ex.sendResponseHeaders(200, out.size.toLong()); ex.responseBody.write(out)
                        }
                    }
                    method == "POST" && path.startsWith("/pins/v1/pins/") -> {
                        commits.incrementAndGet()
                        if (force409.get()) {
                            val r = """{"error":"pin_exists"}""".toByteArray()
                            ex.sendResponseHeaders(409, r.size.toLong()); ex.responseBody.write(r)
                        } else {
                            val cid = path.removePrefix("/pins/v1/pins/")
                            val obj = ap2pGson.fromJson(body.toString(Charsets.UTF_8), JsonObject::class.java)
                            val chks = obj.getAsJsonArray("chunks").map { it.asString }
                            if (dropMissingOnce.compareAndSet(true, false)) {
                                blocks.remove(chks[0])
                                val r = """{"error":"missing_blocks","missing":["${chks[0]}"]}""".toByteArray()
                                ex.sendResponseHeaders(400, r.size.toLong()); ex.responseBody.write(r)
                            } else {
                                val missing = chks.filter { !blocks.containsKey(it) }
                                if (missing.isNotEmpty()) {
                                    val r = ap2pGson.toJson(mapOf("error" to "missing_blocks", "missing" to missing)).toByteArray()
                                    ex.sendResponseHeaders(400, r.size.toLong()); ex.responseBody.write(r)
                                } else {
                                    blocks[cid] = body
                                    pins[cid] = listOf(cid) + chks.distinct()
                                    val r = """{"cid":"$cid","deduped":false}""".toByteArray()
                                    ex.sendResponseHeaders(201, r.size.toLong()); ex.responseBody.write(r)
                                }
                            }
                        }
                    }
                    else -> ex.sendResponseHeaders(404, -1)
                }
            } finally {
                ex.close()
            }
        }
        srv.start()
        try {
            val client = PinClient("http://127.0.0.1:${srv.address.port}", token = "tok")
            val payload = ByteArray(20_000) { (it % 251).toByte() }

            val dCar = client.putBlob(payload, 4096u)
            assertContentEquals(payload, client.getBlob(dCar))
            assertEquals(1, carPosts.get())
            assertEquals(1, carGets.get())

            val dCh = client.putBlobChunked(payload, PinTransferOptions(chunkSize = 4096u))
            assertContentEquals(payload, client.getBlob(dCh))
            assertContentEquals(payload, client.getBlobChunked(dCar))
            assertTrue(commits.get() >= 1)

            forceCarPost.set(413)
            forceCarGet.set(413)
            dropMissingOnce.set(true)
            val dFb = client.putBlob(payload, 4096u)
            assertContentEquals(payload, client.getBlob(dFb))
            assertTrue(headProbes.get() > 0)

            force409.set(true)
            val ex409 = assertFailsWith<Exception> { client.putBlobChunked(payload, PinTransferOptions(chunkSize = 4096u)) }
            assertTrue(ex409.message!!.contains("409"))

            force409.set(false)
            tamperCid.set(pins[dCar.cid]!![1])
            assertFailsWith<Exception> { client.getBlobChunked(dCar) }
        } finally {
            srv.stop(0)
        }
    }

    @Test
    fun mailboxAdaptivePollLimitFallback() = runBlocking {
        val msgs = mutableListOf<Pair<String, String>>()
        val limits = mutableListOf<Int>()
        val lock = Any()
        val srv = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        srv.executor = Executors.newCachedThreadPool()
        srv.createContext("/") { ex ->
            val body = ex.requestBody.readBytes()
            try {
                if (ex.requestMethod == "POST") {
                    val seq = synchronized(lock) {
                        val s = (msgs.size + 1).toString()
                        msgs.add(s to Base64.getEncoder().encodeToString(body))
                        s
                    }
                    val r = """{"seq":"$seq"}""".toByteArray()
                    ex.sendResponseHeaders(201, r.size.toLong()); ex.responseBody.write(r)
                } else if (ex.requestMethod == "GET") {
                    val q = (ex.requestURI.rawQuery ?: "").split("&").associate {
                        val p = it.split("=", limit = 2)
                        p[0] to (p.getOrNull(1) ?: "")
                    }
                    val after = q["after"]?.toIntOrNull() ?: 0
                    val lim = q["limit"]?.toIntOrNull() ?: 50
                    synchronized(lock) { limits.add(lim) }
                    if (lim > 5) {
                        Thread.sleep(350)
                        val r = """{"messages":[],"has_more":false}""".toByteArray()
                        runCatching { ex.sendResponseHeaders(200, r.size.toLong()); ex.responseBody.write(r) }
                    } else {
                        val obj = synchronized(lock) {
                            val filtered = msgs.filter { it.first.toInt() > after }
                            val page = filtered.take(lim)
                            val arr = JsonArray()
                            for ((s, p) in page) arr.add(JsonObject().apply { addProperty("seq", s); addProperty("payload", p) })
                            JsonObject().apply {
                                addProperty("oldest_seq", msgs.firstOrNull()?.first ?: "0")
                                add("messages", arr)
                                addProperty("has_more", filtered.size > lim)
                            }
                        }
                        val r = ap2pGson.toJson(obj).toByteArray()
                        ex.sendResponseHeaders(200, r.size.toLong()); ex.responseBody.write(r)
                    }
                }
            } finally {
                ex.close()
            }
        }
        srv.start()
        try {
            val cfg = NamespaceConfig("app-a")
            val sec = RoomSecret.fromBytes(ByteArray(32) { 7 })
            val mb = MailboxClient(
                baseUrl = "http://127.0.0.1:${srv.address.port}",
                cfg = cfg,
                secret = sec,
                rotation = MailboxRotation(mode = "daily_utc", lookbackDays = 0u),
                token = "tok",
                pollTimeoutMs = 120L,
            )
            mb.use {
                for (i in 0 until 7) it.depositJson(mapOf("n" to i))
                val got = it.poll()
                assertEquals(7, got.size)
                assertEquals(50, limits[0])
                assertTrue(limits.drop(1).all { l -> l == 5 })
            }
        } finally {
            srv.stop(0)
        }
    }
}
