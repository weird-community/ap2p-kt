package ap2p

import okhttp3.Authenticator
import okhttp3.Credentials
import okhttp3.Dns
import okhttp3.OkHttpClient
import java.io.DataInputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.net.URI
import java.net.URLDecoder
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory

data class ProxyConfig(val url: String) {
    override fun toString(): String = "ProxyConfig(<redacted>)"
}

private fun hasCtl(s: String): Boolean = s.any { it.code < 0x20 || it.code == 0x7f }

internal data class ParsedProxy(
    val scheme: String,
    val host: String,
    val port: Int,
    val user: String?,
    val password: String?,
)

internal fun parseProxyConfig(proxy: ProxyConfig): ParsedProxy {
    val raw = proxy.url.trim()
    if (raw.isEmpty() || hasCtl(raw)) {
        throw Ap2pException("invalid or empty proxy URL")
    }
    val u = try {
        URI(raw)
    } catch (e: Exception) {
        throw Ap2pException("invalid proxy URL", e)
    }
    val scheme = u.scheme?.lowercase() ?: throw Ap2pException("missing proxy scheme")
    if (scheme !in setOf("socks5", "socks5h", "http")) {
        throw Ap2pException("unsupported proxy scheme: $scheme")
    }
    val rawHost = u.host ?: throw Ap2pException("missing or invalid proxy host")
    val host = if (rawHost.startsWith("[") && rawHost.endsWith("]")) rawHost.substring(1, rawHost.length - 1) else rawHost
    if (host.isEmpty() || hasCtl(host)) {
        throw Ap2pException("invalid proxy host")
    }
    val port = when {
        u.port == -1 -> if (scheme.startsWith("socks5")) 1080 else 8080
        u.port in 1..65535 -> u.port
        else -> throw Ap2pException("proxy port out of range")
    }
    var user: String? = null
    var password: String? = null
    val userInfo = u.rawUserInfo
    if (!userInfo.isNullOrEmpty()) {
        val idx = userInfo.indexOf(':')
        if (idx >= 0) {
            user = URLDecoder.decode(userInfo.substring(0, idx), Charsets.UTF_8)
            password = URLDecoder.decode(userInfo.substring(idx + 1), Charsets.UTF_8)
        } else {
            user = URLDecoder.decode(userInfo, Charsets.UTF_8)
            password = ""
        }
        if (hasCtl(user) || hasCtl(password)) {
            throw Ap2pException("control character in proxy credentials")
        }
    }
    return ParsedProxy(scheme, host, port, user, password)
}

internal fun buildOkHttpClient(proxy: ProxyConfig?, hostHeader: String?): OkHttpClient {
    val builder = OkHttpClient.Builder()
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .callTimeout(60, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
    if (!hostHeader.isNullOrBlank()) {
        if (hasCtl(hostHeader)) throw Ap2pException("control character in host header")
        builder.addInterceptor { chain ->
            val req = chain.request().newBuilder().header("Host", hostHeader).build()
            chain.proceed(req)
        }
    }
    if (proxy != null) {
        val parsed = parseProxyConfig(proxy)
        when (parsed.scheme) {
            "socks5", "socks5h" -> {
                // Disable JVM-wide proxy so system socksProxyHost cannot override ours.
                builder.proxy(Proxy.NO_PROXY)
                // Prevent local DNS resolution so SOCKS5 receives domain name via ATYP=0x03.
                builder.dns(object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> =
                        listOf(InetAddress.getByAddress(hostname, byteArrayOf(0, 0, 0, 0)))
                })
                builder.socketFactory(
                    Socks5DomainSocketFactory(parsed.host, parsed.port, parsed.user, parsed.password)
                )
            }
            "http" -> {
                builder.proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(parsed.host, parsed.port)))
                if (parsed.user != null || parsed.password != null) {
                    val cred = Credentials.basic(parsed.user.orEmpty(), parsed.password.orEmpty())
                    builder.proxyAuthenticator(Authenticator { _, response ->
                        response.request.newBuilder().header("Proxy-Authorization", cred).build()
                    })
                }
            }
        }
    }
    return builder.build()
}

private class Socks5DomainSocketFactory(
    private val proxyHost: String,
    private val proxyPort: Int,
    private val user: String?,
    private val password: String?,
) : SocketFactory() {
    override fun createSocket(): Socket = Socks5DomainSocket(proxyHost, proxyPort, user, password)
    override fun createSocket(host: String, port: Int): Socket =
        Socks5DomainSocket(proxyHost, proxyPort, user, password).also {
            it.connect(InetSocketAddress.createUnresolved(host, port))
        }
    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
        createSocket(host, port)
    override fun createSocket(address: InetAddress, port: Int): Socket =
        Socks5DomainSocket(proxyHost, proxyPort, user, password).also {
            it.connect(InetSocketAddress(address, port))
        }
    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
        createSocket(address, port)
}

private fun parseIpLiteral(s: String): ByteArray? {
    val clean = if (s.startsWith("[") && s.endsWith("]")) s.substring(1, s.length - 1) else s
    val parts = clean.split('.')
    if (parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.all { it.isDigit() } && p.toIntOrNull() in 0..255 }) {
        return ByteArray(4) { parts[it].toInt().toByte() }
    }
    if (':' in clean) {
        return try {
            val addr = InetAddress.getByName(clean)
            if (addr is Inet6Address) addr.address else null
        } catch (_: Exception) {
            null
        }
    }
    return null
}

private class Socks5DomainSocket(
    private val proxyHost: String,
    private val proxyPort: Int,
    private val user: String?,
    private val password: String?,
) : Socket() {
    override fun connect(endpoint: SocketAddress) = connect(endpoint, 30_000)

    override fun connect(endpoint: SocketAddress, timeout: Int) {
        val target = endpoint as InetSocketAddress
        // Use hostString (never hostName) so IP literals do not trigger reverse-DNS PTR lookups.
        val hostStr = target.hostString
        val port = target.port
        val effTimeout = if (timeout > 0) timeout else 30_000
        super.connect(InetSocketAddress(proxyHost, proxyPort), effTimeout)
        soTimeout = effTimeout
        val out = getOutputStream()
        val inp = DataInputStream(getInputStream())
        val hasAuth = user != null || password != null
        if (hasAuth) {
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            out.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        out.flush()
        val greet = ByteArray(2)
        inp.readFully(greet)
        if (greet[0] != 0x05.toByte()) {
            throw IOException("SOCKS5 bad version")
        }
        if (greet[1] == 0x02.toByte()) {
            val ub = user.orEmpty().toByteArray(Charsets.UTF_8)
            val pb = password.orEmpty().toByteArray(Charsets.UTF_8)
            if (ub.size > 255 || pb.size > 255) throw IOException("SOCKS5 credentials too long")
            val auth = ByteArray(3 + ub.size + pb.size)
            auth[0] = 0x01
            auth[1] = ub.size.toByte()
            System.arraycopy(ub, 0, auth, 2, ub.size)
            auth[2 + ub.size] = pb.size.toByte()
            System.arraycopy(pb, 0, auth, 3 + ub.size, pb.size)
            out.write(auth)
            out.flush()
            val aresp = ByteArray(2)
            inp.readFully(aresp)
            if (aresp[0] != 0x01.toByte() || aresp[1] != 0x00.toByte()) {
                throw IOException("SOCKS5 authentication failed")
            }
        } else if (greet[1] != 0x00.toByte()) {
            throw IOException("SOCKS5 rejected auth methods")
        }

        val ipBytes = parseIpLiteral(hostStr)
        val req = when {
            ipBytes != null && ipBytes.size == 4 -> {
                ByteArray(10).also {
                    it[0] = 0x05; it[1] = 0x01; it[2] = 0x00; it[3] = 0x01
                    System.arraycopy(ipBytes, 0, it, 4, 4)
                    it[8] = ((port shr 8) and 0xff).toByte()
                    it[9] = (port and 0xff).toByte()
                }
            }
            ipBytes != null && ipBytes.size == 16 -> {
                ByteArray(22).also {
                    it[0] = 0x05; it[1] = 0x01; it[2] = 0x00; it[3] = 0x04
                    System.arraycopy(ipBytes, 0, it, 4, 16)
                    it[20] = ((port shr 8) and 0xff).toByte()
                    it[21] = (port and 0xff).toByte()
                }
            }
            else -> {
                val db = hostStr.toByteArray(Charsets.UTF_8)
                if (db.size > 255) throw IOException("SOCKS5 domain too long")
                ByteArray(7 + db.size).also {
                    it[0] = 0x05; it[1] = 0x01; it[2] = 0x00; it[3] = 0x03
                    it[4] = db.size.toByte()
                    System.arraycopy(db, 0, it, 5, db.size)
                    it[5 + db.size] = ((port shr 8) and 0xff).toByte()
                    it[6 + db.size] = (port and 0xff).toByte()
                }
            }
        }
        out.write(req)
        out.flush()

        val hdr = ByteArray(4)
        inp.readFully(hdr)
        if (hdr[0] != 0x05.toByte() || hdr[1] != 0x00.toByte()) {
            throw IOException("SOCKS5 connect failed: ${hdr[1]}")
        }
        val skip = when (hdr[3].toInt() and 0xff) {
            0x01 -> 6
            0x04 -> 18
            0x03 -> inp.readUnsignedByte() + 2
            else -> throw IOException("SOCKS5 unknown ATYP: ${hdr[3]}")
        }
        inp.skipBytes(skip)
    }
}
