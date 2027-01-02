package ap2p

import com.google.gson.JsonObject
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.system.exitProcess

private const val DTLS_FP =
    "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"

private fun arg(args: Array<String>, name: String): String {
    val flag = "--$name"
    val idx = args.indexOf(flag)
    if (idx < 0 || idx + 1 >= args.size) error("missing flag $flag")
    return args[idx + 1]
}

private fun binPayload(): ByteArray = ByteArray(512) { ((it * 17 + 0x42) and 0xff).toByte() }
private fun chunkPayload(): ByteArray = ByteArray(70_000) { ((it * 37 + 13) and 0xff).toByte() }

private class TcpDcStats {
    val textFrames = AtomicInteger(0)
    val binaryFrames = AtomicInteger(0)
    private var dcOpen = false
    private var peerVerified = false
    private var bundleSent = false
    private var onReady: (() -> Unit)? = null

    fun markOpen() {
        val cb: (() -> Unit)? = synchronized(this) {
            dcOpen = true
            if (peerVerified && !bundleSent) {
                bundleSent = true
                onReady
            } else null
        }
        cb?.invoke()
    }

    fun markPeerVerified() {
        val cb: (() -> Unit)? = synchronized(this) {
            peerVerified = true
            if (dcOpen && !bundleSent) {
                bundleSent = true
                onReady
            } else null
        }
        cb?.invoke()
    }

    fun setOnReady(cb: () -> Unit) {
        val fire = synchronized(this) {
            onReady = cb
            if (dcOpen && peerVerified && !bundleSent) {
                bundleSent = true
                true
            } else false
        }
        if (fire) cb()
    }
}

private class TcpDcAdapter(
    private val cbs: RtcCallbacks,
    private val stats: TcpDcStats,
) : RtcPeerAdapter {
    private val closed = AtomicBoolean(false)
    private var sock: Socket? = null
    private var server: ServerSocket? = null
    private var out: DataOutputStream? = null

    private fun makeSdp(role: String, port: Int): String =
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.10\r\n" +
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 $DTLS_FP\r\n" +
            "a=setup:$role\r\na=mid:0\r\na=sctp-port:$port\r\n"

    override fun createOffer() {
        val ss = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = ss.localPort
        synchronized(this) { server = ss }
        thread(isDaemon = true) {
            runCatching {
                val c = ss.accept()
                ss.close()
                attach(c)
            }
        }
        cbs.onLocalOffer(makeSdp("actpass", port))
        cbs.onLocalIceCandidate(IceCandidatePayload("candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", "0", 0u))
        cbs.onLocalIceCandidate(IceCandidatePayload("candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321", "0", 0u))
    }

    override fun createAnswer(remoteSdp: String) {
        if (remoteSdp.contains("192.0.2.10") || !remoteSdp.contains("c=IN IP4 0.0.0.0")) {
            error("FAIL: leaked IP in remote offer SDP: $remoteSdp")
        }
        val port = remoteSdp.split("\r\n").first { it.startsWith("a=sctp-port:") }.substringAfter(":").toInt()
        val c = Socket("127.0.0.1", port)
        cbs.onLocalAnswer(makeSdp("active", port))
        cbs.onLocalIceCandidate(IceCandidatePayload("candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host", "0", 0u))
        cbs.onLocalIceCandidate(IceCandidatePayload("candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322", "0", 0u))
        attach(c)
    }

    override fun setRemoteAnswer(remoteSdp: String) {
        if (remoteSdp.contains("192.0.2.10") || !remoteSdp.contains("c=IN IP4 0.0.0.0")) {
            error("FAIL: leaked IP in remote answer SDP")
        }
    }

    override fun addIceCandidate(candidate: IceCandidatePayload?) {
        if (candidate != null && (candidate.candidate.contains("192.0.2.10") || candidate.candidate.contains("typ host"))) {
            error("FAIL: unscrubbed ICE candidate: ${candidate.candidate}")
        }
    }

    private fun attach(c: Socket) {
        synchronized(this) {
            if (closed.get()) {
                c.close()
                return
            }
            sock = c
            out = DataOutputStream(c.getOutputStream())
        }
        cbs.onDcOpen()
        stats.markOpen()
        thread(isDaemon = true) { readLoop(c) }
    }

    private fun readLoop(c: Socket) {
        runCatching {
            val inp = DataInputStream(c.getInputStream())
            while (!closed.get()) {
                val kind = inp.readUnsignedByte()
                val len = inp.readInt()
                val payload = ByteArray(len)
                inp.readFully(payload)
                if (kind == 0) {
                    stats.textFrames.incrementAndGet()
                    cbs.onDcText(String(payload, Charsets.UTF_8))
                } else {
                    stats.binaryFrames.incrementAndGet()
                    cbs.onDcBinary(payload)
                }
            }
        }
        cbs.onDcClosed()
    }

    private fun writeFrame(kind: Int, payload: ByteArray) {
        synchronized(this) {
            val dos = out ?: return
            if (closed.get()) return
            runCatching {
                dos.writeByte(kind)
                dos.writeInt(payload.size)
                dos.write(payload)
                dos.flush()
            }
        }
    }

    override fun sendText(text: String) = writeFrame(0, text.toByteArray(Charsets.UTF_8))
    override fun sendBinary(data: ByteArray) = writeFrame(1, data)

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        synchronized(this) {
            runCatching { sock?.shutdownOutput() }
            runCatching { sock?.close() }
            runCatching { server?.close() }
            sock = null
            out = null
            server = null
        }
    }
}

fun main(args: Array<String>) {
    try {
        runBlocking {
            withTimeout(25_000) {
                runPeer(args)
            }
        }
        exitProcess(0)
    } catch (e: Throwable) {
        System.err.println("interop_peer error: ${e.message}")
        e.printStackTrace(System.err)
        exitProcess(1)
    }
}

private suspend fun runPeer(args: Array<String>) {
    val role = arg(args, "role")
    val url = arg(args, "url").trimEnd('/')
    val host = arg(args, "host")
    val namespace = arg(args, "namespace")
    val channelLabel = arg(args, "channel-label")
    val secretB64 = arg(args, "secret")
    val outFile = File(arg(args, "out"))
    val label = arg(args, "label")

    val cfg = NamespaceConfig(namespace, channelLabel = channelLabel)
    val secret = RoomSecret.fromBase64Url(secretB64)
    val identity = HybridIdentity.generate(cfg)
    val myFp = identity.fingerprint()
    val myBundle = PrivateBundle.generate()
    val myBid = myBundle.signWithIdentity(identity, cfg)
    val myPubB64 = myBundle.publicBundleBase64Url(myBid)

    val stats = TcpDcStats()
    val wsUrl = url.replaceFirst("^http:".toRegex(), "ws:").replaceFirst("^https:".toRegex(), "wss:") + "/ws"
    val room = Room.connect(
        RoomOptions(
            wsUrl = wsUrl,
            config = cfg,
            secret = secret,
            identity = identity,
            ipPrivacy = IpPrivacyMode.TRUSTED_DIRECT,
            hasTurnServers = true,
            hostHeader = host,
            rtcFactory = { _, _, _, _, cbs -> TcpDcAdapter(cbs, stats) },
        )
    )
    val mbx = MailboxClient(
        baseUrl = url,
        cfg = cfg,
        secret = secret,
        rotation = MailboxRotation("daily_utc", 1u),
        hostHeader = host,
    )
    val ctx = "interop-session/v1"

    if (role == "sender") {
        var peerFp: Fingerprint? = null
        var sess: Session? = null
        var safety = ""
        var sentData = false
        while (true) {
            when (val ev = room.events.receive()) {
                is RoomEvent.PeerVerified -> peerFp = ev.identity
                is RoomEvent.Message -> {
                    val p = ev.payload.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                    when (p.get("t")?.asString) {
                        "bundle" -> {
                            val pb = parsePublicBundleBase64Url(p.get("b").asString) ?: error("bad bundle")
                            if (!sentData) {
                                sentData = true
                                mbx.depositJson(mapOf("kind_tag" to "mailbox", "from" to label))
                                room.sendJson(mapOf("t" to "msg", "from" to label))
                                room.sendBinary(binPayload())
                                room.sendBinary(chunkPayload())
                            }
                            val s = Session.begin(cfg, myBundle, pb, ctx, myBid)
                            val s1 = s.seal("pq-start-$label".toByteArray(Charsets.UTF_8), pb, ctx)
                            safety = s.safetyNumber()
                            sess = s
                            room.sendJson(mapOf("t" to "s1", "env" to Base64.getEncoder().encodeToString(s1)))
                        }
                        "s2" -> {
                            val env = Base64.getDecoder().decode(p.get("env").asString)
                            val out = sess!!.open(env)
                            check(out is SessionOpenOutcome.Opened && String(out.plaintext, Charsets.UTF_8).startsWith("pq-reply-"))
                            val fp = checkNotNull(peerFp)
                            val report = JsonObject().apply {
                                addProperty("role", "sender")
                                addProperty("label", label)
                                addProperty("self_fp_hex", myFp.hex)
                                addProperty("self_fp_emoji", myFp.emoji)
                                addProperty("peer_fp_hex", fp.hex)
                                addProperty("peer_fp_emoji", fp.emoji)
                                addProperty("safety_number", safety)
                                addProperty("dc_text_frames", stats.textFrames.get())
                                addProperty("dc_binary_frames", stats.binaryFrames.get())
                            }
                            outFile.writeText(ap2pGson.toJson(report))
                            room.close()
                            return
                        }
                    }
                }
                else -> {}
            }
        }
    } else {
        var peerFp: Fingerprint? = null
        var gotMsg = false
        var gotBin = false
        var gotChunk = false
        var gotMbx = false
        var gotS1 = false
        var safety = ""
        val wantBin = binPayload()
        val wantChunk = chunkPayload()

        stats.setOnReady {
            room.sendJson(mapOf("t" to "bundle", "b" to myPubB64))
        }

        while (!(gotMsg && gotBin && gotChunk && gotMbx && gotS1)) {
            when (val ev = room.events.receive()) {
                is RoomEvent.PeerVerified -> {
                    peerFp = ev.identity
                    stats.markPeerVerified()
                }
                is RoomEvent.Message -> {
                    val p = ev.payload.takeIf { it.isJsonObject }?.asJsonObject ?: continue
                    when (p.get("t")?.asString) {
                        "msg" -> {
                            gotMsg = true
                            repeat(20) {
                                val polled = mbx.poll()
                                if (polled.any {
                                        it.isJsonObject &&
                                            it.asJsonObject.get("payload")?.takeIf { x -> x.isJsonObject }
                                                ?.asJsonObject?.get("kind_tag")?.asString == "mailbox"
                                    }) {
                                    gotMbx = true
                                    return@repeat
                                }
                                kotlinx.coroutines.delay(100)
                            }
                            check(gotMbx) { "missing mailbox deposit" }
                        }
                        "s1" -> {
                            val env = Base64.getDecoder().decode(p.get("env").asString)
                            val (rs, pt) = checkNotNull(Session.accept(cfg, myBundle, env, ctx, myBid))
                            check(String(pt, Charsets.UTF_8).startsWith("pq-start-"))
                            safety = rs.safetyNumber()
                            rs.prepareResponderTurn()
                            val s2 = rs.seal("pq-reply-$label".toByteArray(Charsets.UTF_8))
                            room.sendJson(mapOf("t" to "s2", "env" to Base64.getEncoder().encodeToString(s2)))
                            gotS1 = true
                        }
                    }
                }
                is RoomEvent.Binary -> {
                    when (ev.data.size) {
                        wantBin.size -> { check(ev.data.contentEquals(wantBin)); gotBin = true }
                        wantChunk.size -> { check(ev.data.contentEquals(wantChunk)); gotChunk = true }
                        else -> error("unexpected bin len ${ev.data.size}")
                    }
                }
                else -> {}
            }
        }
        val fp = checkNotNull(peerFp)
        val report = JsonObject().apply {
            addProperty("role", "receiver")
            addProperty("label", label)
            addProperty("self_fp_hex", myFp.hex)
            addProperty("self_fp_emoji", myFp.emoji)
            addProperty("peer_fp_hex", fp.hex)
            addProperty("peer_fp_emoji", fp.emoji)
            addProperty("safety_number", safety)
            addProperty("dc_text_frames", stats.textFrames.get())
            addProperty("dc_binary_frames", stats.binaryFrames.get())
        }
        outFile.writeText(ap2pGson.toJson(report))
        kotlinx.coroutines.withTimeoutOrNull(500) {
            while (true) {
                val ev = room.events.receiveCatching().getOrNull() ?: break
                if (ev is RoomEvent.PeerLeft || ev is RoomEvent.WsClosed) break
            }
        }
        room.close()
    }
}
