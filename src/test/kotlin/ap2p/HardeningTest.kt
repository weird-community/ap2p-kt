package ap2p

import com.google.gson.JsonPrimitive
import kotlinx.coroutines.runBlocking
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.*

private fun sha256Hex(s: String): String =
    MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

class HardeningTest {
    @Test
    fun redactedAndDisposeAndNativePathValidation() {
        val cfg = NamespaceConfig("org.example.kt/v1")
        val sec = RoomSecret.generate()
        val id = HybridIdentity.generate(cfg)
        val bundle = PrivateBundle.generate()
        for (obj in listOf(sec, id, bundle)) {
            assertEquals("<redacted>", obj.toString())
        }
        assertEquals("<redacted>", SealedExport(byteArrayOf(1), 1u, byteArrayOf(2)).toString())
        assertEquals("Opened(<redacted>)", SessionOpenOutcome.Opened("secret".toByteArray()).toString())
        assertFalse(RoomEvent.Message("a", JsonPrimitive("secret")).toString().contains("secret"))
        assertFalse(RoomEvent.Binary("a", "secret".toByteArray()).toString().contains("secret"))
        assertFailsWith<IllegalArgumentException> { Ap2pNative.configure("relative/path.dylib") }
        sec.close()
        assertFailsWith<Ap2pException> { sec.toBase64Url() }
    }

    @Test
    fun proxyConfigValidation() {
        assertFailsWith<Ap2pException> { parseProxyConfig(ProxyConfig("")) }
        assertFailsWith<Ap2pException> { parseProxyConfig(ProxyConfig("   ")) }
        assertFailsWith<Ap2pException> { parseProxyConfig(ProxyConfig("ftp://127.0.0.1:21")) }
        assertFailsWith<Ap2pException> { parseProxyConfig(ProxyConfig("socks5://tor_proxy:9050")) }
        assertFailsWith<Ap2pException> { parseProxyConfig(ProxyConfig("socks5://127.0.0.1:99999")) }
        assertEquals(1080, parseProxyConfig(ProxyConfig("socks5://127.0.0.1")).port)
        assertEquals(8080, parseProxyConfig(ProxyConfig("http://127.0.0.1")).port)
    }

    @Test
    fun keystoreAndFileCustodyAntiRollbackAndSlotBinding() = runBlocking {
        val cfg = NamespaceConfig("org.example.kt-cust/v1", storagePrefix = "acme-kt")
        val aB = PrivateBundle.generate()
        val bB = PrivateBundle.generate()
        val bPub = bB.publicBundleJson()
        val alice = Session.begin(cfg, aB, bPub, "ctx")

        val dir = Files.createTempDirectory("ap2p-kt-cust-").resolve("sub")
        try {
            val p12 = dir.resolve("store.p12").toFile()
            assertFailsWith<IllegalArgumentException> { JvmKeyStoreCustody(cfg, p12, charArrayOf()) }
            val ks = JvmKeyStoreCustody(cfg, p12, "changeit".toCharArray())
            val g = SealedStateGuard()
            ks.sealAndSave("../s1", alice, g, "m1".toByteArray(), bPub, "ctx")
            assertEquals(
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(p12.toPath()),
            )
            val sealedFile = dir.resolve("${sha256Hex("acme-kt:../s1")}.sealed")
            assertTrue(Files.exists(sealedFile))
            val gen1 = Files.readAllBytes(sealedFile)
            ks.sealAndSave("../s1", alice, g, "m2".toByteArray(), bPub, "ctx")
            val latest = SealedStateGuard.withExpected(g.lastGeneration()!!, g.lastSaveToken()!!)
            Files.write(sealedFile, gen1)
            assertFailsWith<Ap2pException> { ks.loadSession("../s1", latest) }
            assertFailsWith<Ap2pException> { ks.loadSession("../s1", SealedStateGuard.forSlot("session:other")) }
            ks.close()

            val fc = KeyfileCustody.open(dir, cfg)
            val g2 = SealedStateGuard()
            fc.saveSession("../s2", alice, g2)
            val keyPath = dir.resolve("${sha256Hex("acme-kt")}.key")
            assertTrue(Files.exists(dir.resolve("${sha256Hex("../s2")}.sealed")))
            assertEquals(
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(keyPath),
            )
            fc.loadSession("../s2", g2)
            Files.setPosixFilePermissions(
                keyPath,
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OTHERS_READ),
            )
            assertFailsWith<SecurityException> { KeyfileCustody.open(dir, cfg) }
            Files.setPosixFilePermissions(keyPath, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
            fc.close()
            assertFailsWith<Ap2pException> { fc.loadSession("../s2", g2) }
        } finally {
            dir.parent.toFile().deleteRecursively()
        }
    }

    @Test
    fun socks5Atyp03AndIpLiteralProxy() = runBlocking {
        // Case 1: domain name -> ATYP=0x03
        runSocks5Case("http://hidden.example.invalid", expectedAtyp = 0x03)
        // Case 2: IPv4 literal -> ATYP=0x01 (no reverse DNS PTR lookup)
        runSocks5Case("http://203.0.113.7", expectedAtyp = 0x01)
    }

    private suspend fun runSocks5Case(targetBase: String, expectedAtyp: Int) {
        val target = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val tPort = target.localPort
        thread(isDaemon = true) {
            target.use { ss ->
                ss.accept().use { c ->
                    val buf = ByteArray(4096)
                    c.getInputStream().read(buf)
                    val body = """{"seq":"1"}"""
                    c.getOutputStream().write(
                        ("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n$body").toByteArray()
                    )
                    c.getOutputStream().flush()
                }
            }
        }

        val proxy = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val pPort = proxy.localPort
        val sawAtyp = AtomicInteger(-1)
        thread(isDaemon = true) {
            proxy.use { ss ->
                ss.accept().use { c ->
                    val inp = DataInputStream(c.getInputStream())
                    val out = c.getOutputStream()
                    inp.readFully(ByteArray(3))
                    out.write(byteArrayOf(0x05, 0x00))
                    out.flush()
                    val hdr = ByteArray(4)
                    inp.readFully(hdr)
                    val atyp = hdr[3].toInt() and 0xff
                    sawAtyp.set(atyp)
                    when (atyp) {
                        0x01 -> inp.skipBytes(6)
                        0x04 -> inp.skipBytes(18)
                        0x03 -> inp.skipBytes(inp.readUnsignedByte() + 2)
                    }
                    Socket("127.0.0.1", tPort).use { up ->
                        out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                        out.flush()
                        val t1 = thread(isDaemon = true) { runCatching { c.getInputStream().copyTo(up.getOutputStream()) } }
                        runCatching { up.getInputStream().copyTo(c.getOutputStream()) }
                        t1.join(500)
                    }
                }
            }
        }

        val cfg = NamespaceConfig("org.example.kt-proxy/v1")
        val sec = RoomSecret.generate()
        val mbx = MailboxClient(
            baseUrl = "$targetBase:$tPort",
            cfg = cfg,
            secret = sec,
            token = "preset",
            proxy = ProxyConfig("socks5://127.0.0.1:$pPort"),
        )
        val seq = mbx.depositJson(mapOf("via" to "socks5"))
        assertEquals("1", seq)
        assertEquals(expectedAtyp, sawAtyp.get())
        mbx.close()
    }
}
