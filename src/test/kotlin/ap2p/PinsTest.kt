package ap2p

import com.google.gson.JsonParser
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.net.InetSocketAddress
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

private fun hexToBytesPin(h: String): ByteArray =
    ByteArray(h.length / 2) { i -> h.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

private fun bytesToHexPin(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

class PinsTest {
    @Test
    fun blobMerkleVectorsMatch() {
        val localVec = File("spec/vectors/blob-merkle.json")
        val vecFile = if (localVec.isFile) localVec else File("../../spec/vectors/blob-merkle.json")
        val v = JsonParser.parseString(vecFile.readText()).asJsonObject
        val pt = hexToBytesPin(v.get("plaintext_hex").asString)
        val key = v.get("key_b64url").asString
        val cs = v.get("chunk_size").asInt.toUInt()
        val (desc, car) = BlobCodec.packCar(pt, key, cs)
        val expDesc = ap2pGson.fromJson(v.get("descriptor"), BlobDescriptor::class.java)
        assertEquals(expDesc, desc)
        assertEquals(v.get("car_len").asInt, car.size)
        assertArrayEquals(pt, BlobCodec.unpackCar(car, desc))
        assertTrue(BlobCodec.verifyPlaintext(desc, pt))
        assertFalse(BlobCodec.verifyPlaintext(desc, ByteArray(pt.size)))

        val cid = BlobCodec.cidRaw("ap2p-merkle-vector".toByteArray())
        assertEquals(v.get("sample_raw_cid_hex").asString, bytesToHexPin(cid))
        assertEquals(v.get("sample_raw_cid_base32").asString, BlobCodec.cidToBase32(cid))
        assertArrayEquals(cid, BlobCodec.cidFromBase32(v.get("sample_raw_cid_base32").asString))

        val ct1 = Base64.getDecoder().decode(v.get("chunk_1_ct_b64").asString)
        val proof1 = hexToBytesPin(v.get("chunk_1_proof_hex").asString)
        val root = Base64.getUrlDecoder().decode(v.get("merkle_root_b64url").asString)
        assertTrue(BlobCodec.verifyMerkleProof(ct1, proof1, root))
        assertFalse(BlobCodec.verifyMerkleProof("bad".toByteArray(), proof1, root))

        val f = BlobCodec.decodeAp2f(hexToBytesPin(v.get("ap2f_sample_hex").asString))
        assertNotNull(f)
        assertEquals(3, f!!.kind.toInt())
        assertEquals(1, f.index.toInt())
        assertEquals(3, f.total.toInt())
        assertEquals("0f1e2d3c4b5a69788796a5b4c3d2e1f0", f.targetPeer)
    }

    private fun startFakePinServer(tok: String): Triple<HttpServer, AtomicBoolean, String> {
        val cars = ConcurrentHashMap<String, ByteArray>()
        val blocks = ConcurrentHashMap<String, ByteArray>()
        val corruptNext = AtomicBoolean(false)
        val srv = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        srv.createContext("/pin-credentials") { ex ->
            val body = """{"token":"$tok","ttl":3600}""".toByteArray()
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        srv.createContext("/pins/v1/") { ex ->
            if (ex.requestHeaders.getFirst("Authorization") != "Bearer $tok") {
                ex.sendResponseHeaders(401, -1)
                ex.close()
                return@createContext
            }
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "POST" && path == "/pins/v1/car" -> {
                    cars["root"] = ex.requestBody.readAllBytes()
                    ex.sendResponseHeaders(201, -1)
                }
                method == "GET" && path.startsWith("/pins/v1/car/") -> {
                    val d = cars["root"]?.copyOf()
                    if (d == null) {
                        ex.sendResponseHeaders(404, -1)
                    } else {
                        if (corruptNext.compareAndSet(true, false)) d[d.size - 1] = (d[d.size - 1].toInt() xor 0xff).toByte()
                        ex.responseHeaders.set("Content-Type", "application/vnd.ipld.car")
                        ex.sendResponseHeaders(200, d.size.toLong())
                        ex.responseBody.use { it.write(d) }
                    }
                }
                method == "PUT" && path.startsWith("/pins/v1/blocks/") -> {
                    blocks[path.removePrefix("/pins/v1/blocks/")] = ex.requestBody.readAllBytes()
                    ex.sendResponseHeaders(201, -1)
                }
                method == "GET" && path.startsWith("/pins/v1/blocks/") -> {
                    val d = blocks[path.removePrefix("/pins/v1/blocks/")]
                    if (d == null) ex.sendResponseHeaders(404, -1)
                    else {
                        ex.sendResponseHeaders(200, d.size.toLong())
                        ex.responseBody.use { it.write(d) }
                    }
                }
                method == "HEAD" && path.startsWith("/pins/v1/blocks/") -> {
                    val exists = blocks.containsKey(path.removePrefix("/pins/v1/blocks/"))
                    ex.sendResponseHeaders(if (exists) 200 else 404, -1)
                }
                method == "DELETE" && path.startsWith("/pins/v1/pins/") -> {
                    cars.remove("root")
                    ex.sendResponseHeaders(200, -1)
                }
                else -> ex.sendResponseHeaders(404, -1)
            }
            ex.close()
        }
        srv.start()
        return Triple(srv, corruptNext, "http://127.0.0.1:${srv.address.port}")
    }

    @Test
    fun pinClientFailoverAndAp2fResume() = runBlocking {
        val (s1, c1, u1) = startFakePinServer("k1")
        val (s2, _, u2) = startFakePinServer("k2")
        try {
            val client = PinClient(listOf(PinEndpoint(u1), PinEndpoint(u2)))
            val data = ByteArray(20_000) { i -> ((i * 23 + 9) and 0xff).toByte() }
            val desc = client.putBlob(data, 4096u)
            c1.set(true)
            assertArrayEquals(data, client.getBlob(desc))

            val cid = client.putBlock("kt-blk".toByteArray())
            assertTrue(client.hasBlock(cid))
            assertArrayEquals("kt-blk".toByteArray(), client.getBlock(cid))
            client.deletePin(desc.cid)
            assertThrows(Ap2pException::class.java) { PinClient("http://abc.onion") }

            val alice = "a".repeat(32)
            val bob = "b".repeat(32)
            val mallory = "c".repeat(32)
            val sender = BlobSender(bob, data, 4096u, 3)
            val recv = BlobReceiver(bob)
            val offer = sender.offerFrame()
            val (r0, _) = recv.handleFrame(alice, offer)
            val win = sender.handleFrame(bob, r0[0])
            assertEquals(3, win.size)
            val forged = win[0].copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            assertTrue(recv.handleFrame(alice, forged).first.isEmpty())
            assertTrue(recv.handleFrame(mallory, win[0]).first.isEmpty())
            recv.handleFrame(alice, win[0])
            val resume = recv.resumeRequest(sender.transferIdHex)!!
            val q = ArrayDeque(sender.handleFrame(bob, resume))
            var doneId: String? = null
            while (q.isNotEmpty()) {
                val frame = q.removeFirst()
                val (acks, done) = recv.handleFrame(alice, frame)
                if (done != null) doneId = done
                for (a in acks) q.addAll(sender.handleFrame(bob, a))
            }
            assertEquals(sender.transferIdHex, doneId)
            val gotStream = recv.takeCompleted(sender.transferIdHex)!!
            assertArrayEquals(data, gotStream)
            assertTrue(BlobCodec.verifyPlaintext(sender.descriptor, gotStream))
            for (bad in listOf("[]", "null")) {
                val badOffer = BlobCodec.encodeAp2f(
                    uniffi.ap2p_ffi.FfiAp2fFrame(1u, ByteArray(16) { 0x77 }, 0u, 1u, bob, bad.toByteArray())
                )
                assertTrue(recv.handleFrame(alice, badOffer).first.isEmpty())
            }
            val sw = BlobSender(bob, data, 4096u, 3)
            val total = ((data.size + 4095) / 4096)
            val fakeAck = BlobCodec.encodeAp2f(
                uniffi.ap2p_ffi.FfiAp2fFrame(4u, sw.transferId, total.toUInt(), total.toUInt(), alice, java.nio.ByteBuffer.allocate(4).putInt(total).array())
            )
            assertTrue(sw.handleFrame(bob, fakeAck).isEmpty())
            val rr = BlobCodec.encodeAp2f(
                uniffi.ap2p_ffi.FfiAp2fFrame(2u, sw.transferId, 0u, total.toUInt(), alice, java.nio.ByteBuffer.allocate(8).putInt(0).putInt(total).array())
            )
            assertEquals(3, sw.handleFrame(bob, rr).size)
        } finally {
            s1.stop(0)
            s2.stop(0)
        }
    }

    @Test
    fun pinTransferTimeoutScaling() {
        assertEquals(45L, pinTransferTimeoutSeconds(-1))
        assertEquals(45L, pinTransferTimeoutSeconds(0))
        assertEquals(45L, pinTransferTimeoutSeconds(1))
        assertEquals(45L, pinTransferTimeoutSeconds(30 * 65_536))
        assertEquals(46L, pinTransferTimeoutSeconds(30 * 65_536 + 1))
        assertEquals(527L, pinTransferTimeoutSeconds(32 * 1024 * 1024))
        assertEquals(1039L, pinTransferTimeoutSeconds(64 * 1024 * 1024))
        assertEquals(45L, pinBlockTimeoutSeconds(0))
        assertEquals(79L, pinBlockTimeoutSeconds(65_536))
    }
}
