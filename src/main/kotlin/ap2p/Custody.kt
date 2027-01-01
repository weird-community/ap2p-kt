package ap2p

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.spec.SecretKeySpec

private fun randomKey32(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

private fun sha256Hex(s: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
}

private fun syncDirectory(dir: Path) {
    try {
        FileChannel.open(dir, StandardOpenOption.READ).use { it.force(true) }
    } catch (_: Exception) {
        // Windows / filesystems that disallow opening directories
    }
}

private fun ensureSecureDir(dir: Path) {
    if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
        Files.createDirectories(dir)
        try {
            Files.setPosixFilePermissions(
                dir,
                setOf(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE,
                ),
            )
        } catch (_: UnsupportedOperationException) {
        }
    }
    if (Files.isSymbolicLink(dir) || !Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
        throw SecurityException("custody path is not a regular directory")
    }
    try {
        val perms = Files.getPosixFilePermissions(dir, LinkOption.NOFOLLOW_LINKS)
        val bad = perms.any {
            it == PosixFilePermission.GROUP_READ ||
                it == PosixFilePermission.GROUP_WRITE ||
                it == PosixFilePermission.GROUP_EXECUTE ||
                it == PosixFilePermission.OTHERS_READ ||
                it == PosixFilePermission.OTHERS_WRITE ||
                it == PosixFilePermission.OTHERS_EXECUTE
        }
        if (bad) {
            throw SecurityException("permissive custody directory mode: $perms")
        }
        val currentUser = System.getProperty("user.name")
        val owner = Files.getOwner(dir, LinkOption.NOFOLLOW_LINKS)?.name
        if (owner != null && currentUser != null && owner != currentUser) {
            throw SecurityException("custody directory owned by another user")
        }
    } catch (_: UnsupportedOperationException) {
    }
}

private fun readSecureFile(path: Path): ByteArray {
    if (Files.isSymbolicLink(path) || !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
        throw SecurityException("custody file is not a regular file")
    }
    try {
        val perms = Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
        val bad = perms.any {
            it == PosixFilePermission.GROUP_READ ||
                it == PosixFilePermission.GROUP_WRITE ||
                it == PosixFilePermission.GROUP_EXECUTE ||
                it == PosixFilePermission.OTHERS_READ ||
                it == PosixFilePermission.OTHERS_WRITE ||
                it == PosixFilePermission.OTHERS_EXECUTE
        }
        if (bad) {
            throw SecurityException("permissive keyfile mode: $perms")
        }
        val currentUser = System.getProperty("user.name")
        val owner = Files.getOwner(path, LinkOption.NOFOLLOW_LINKS)?.name
        if (owner != null && currentUser != null && owner != currentUser) {
            throw SecurityException("custody file owned by another user")
        }
    } catch (_: UnsupportedOperationException) {
    }
    return Files.readAllBytes(path)
}

private fun writeAtomic0600(target: Path, data: ByteArray) {
    ensureSecureDir(target.parent)
    val tmp = Files.createTempFile(target.parent, ".${target.fileName}.", ".tmp")
    try {
        try {
            Files.setPosixFilePermissions(tmp, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        } catch (_: UnsupportedOperationException) {
        }
        FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING).use { ch ->
            val buf = ByteBuffer.wrap(data)
            while (buf.hasRemaining()) {
                ch.write(buf)
            }
            ch.force(true)
        }
        Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        syncDirectory(target.parent)
    } catch (e: Exception) {
        Files.deleteIfExists(tmp)
        throw e
    }
}

private fun createExclusive0600(target: Path, data: ByteArray): Boolean {
    return try {
        FileChannel.open(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { ch ->
            try {
                Files.setPosixFilePermissions(
                    target,
                    setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                )
            } catch (_: UnsupportedOperationException) {
            }
            val buf = ByteBuffer.wrap(data)
            while (buf.hasRemaining()) {
                ch.write(buf)
            }
            ch.force(true)
        }
        syncDirectory(target.parent)
        true
    } catch (_: FileAlreadyExistsException) {
        false
    }
}

private fun bindSlot(guard: SealedStateGuard, slot: String) {
    val existing = guard.slot()
    if (existing == null) {
        guard.setSlot(slot)
    } else if (existing != slot) {
        throw Ap2pException("state guard slot mismatch")
    }
}

/**
 * Software PKCS12 KeyStore custody with atomic `0600` writes, slot binding, and key zeroing.
 * Note: This is a file-based software PKCS12 keystore, NOT hardware-backed Android Keystore.
 */
class JvmKeyStoreCustody(
    private val cfg: NamespaceConfig,
    private val keyStoreFile: File,
    password: CharArray,
) : Closeable {
    private val mutex = Mutex()
    private val password: CharArray
    private val alias = "${sha256Hex(cfg.storagePrefix())}-master"
    @Volatile
    private var closed = false

    init {
        require(password.isNotEmpty()) { "keystore password must not be empty" }
        this.password = password.copyOf()
    }

    private fun checkOpen() {
        if (closed) throw Ap2pException("custody closed")
    }

    private fun loadOrCreateKey(): ByteArray {
        val ks = KeyStore.getInstance("PKCS12")
        val parent = keyStoreFile.toPath().toAbsolutePath().parent
        ensureSecureDir(parent)
        if (keyStoreFile.exists()) {
            val raw = readSecureFile(keyStoreFile.toPath())
            raw.inputStream().use { ks.load(it, password) }
            val existing = ks.getKey(alias, password)
            if (existing != null) {
                return existing.encoded
            }
        } else {
            ks.load(null, password)
        }
        val keyBytes = randomKey32()
        val entry = KeyStore.SecretKeyEntry(SecretKeySpec(keyBytes, "AES"))
        ks.setEntry(alias, entry, KeyStore.PasswordProtection(password))
        val baos = ByteArrayOutputStream()
        ks.store(baos, password)
        writeAtomic0600(keyStoreFile.toPath(), baos.toByteArray())
        return keyBytes
    }

    private fun sessionPath(id: String): Path =
        keyStoreFile.toPath().toAbsolutePath().parent.resolve("${sha256Hex(cfg.storagePrefix() + ":" + id)}.sealed")

    suspend fun saveSession(id: String, session: Session, guard: SealedStateGuard): SealedExport {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(guard, "session:$id")
            val key = loadOrCreateKey()
            try {
                val exp = session.exportSealed(key, guard)
                writeAtomic0600(sessionPath(id), exp.blob)
                exp
            } finally {
                key.fill(0)
            }
        }
    }

    suspend fun sealAndSave(
        id: String,
        session: Session,
        guard: SealedStateGuard,
        plaintext: ByteArray,
        theirBundleJson: String? = null,
        context: String? = null,
    ): ByteArray {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(guard, "session:$id")
            val key = loadOrCreateKey()
            try {
                val env = session.seal(plaintext, theirBundleJson, context)
                val exp = session.exportSealed(key, guard)
                writeAtomic0600(sessionPath(id), exp.blob)
                env
            } finally {
                key.fill(0)
            }
        }
    }

    suspend fun loadSession(id: String, expected: SealedStateGuard): Pair<Session, SealedStateGuard> {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(expected, "session:$id")
            val key = loadOrCreateKey()
            try {
                val blob = readSecureFile(sessionPath(id))
                Session.importSealed(cfg, key, blob, expected)
            } finally {
                key.fill(0)
            }
        }
    }

    override fun close() {
        if (!closed) {
            closed = true
            password.fill('\u0000')
        }
    }

    override fun toString(): String = "<redacted>"
}

/**
 * POSIX `0600` keyfile custody with `0700` dir, SHA-256 filenames, fsync, slot binding, and key zeroing.
 */
class KeyfileCustody private constructor(
    private val dir: Path,
    private val cfg: NamespaceConfig,
    private val key: ByteArray,
) : Closeable {
    private val mutex = Mutex()
    @Volatile
    private var closed = false

    companion object {
        fun open(dir: Path, cfg: NamespaceConfig): KeyfileCustody {
            ensureSecureDir(dir)
            val keyPath = dir.resolve("${sha256Hex(cfg.storagePrefix())}.key")
            val key = if (Files.exists(keyPath, LinkOption.NOFOLLOW_LINKS)) {
                readSecureFile(keyPath).also {
                    require(it.size == 32) { "invalid keyfile length" }
                }
            } else {
                val fresh = randomKey32()
                if (createExclusive0600(keyPath, fresh)) {
                    fresh
                } else {
                    fresh.fill(0)
                    readSecureFile(keyPath).also {
                        require(it.size == 32) { "invalid keyfile length" }
                    }
                }
            }
            return KeyfileCustody(dir, cfg, key)
        }
    }

    private fun checkOpen() {
        if (closed) throw Ap2pException("custody closed")
    }

    private fun sessionPath(id: String): Path = dir.resolve("${sha256Hex(id)}.sealed")

    suspend fun saveSession(id: String, session: Session, guard: SealedStateGuard): SealedExport {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(guard, "session:$id")
            val exp = session.exportSealed(key, guard)
            writeAtomic0600(sessionPath(id), exp.blob)
            exp
        }
    }

    suspend fun sealAndSave(
        id: String,
        session: Session,
        guard: SealedStateGuard,
        plaintext: ByteArray,
        theirBundleJson: String? = null,
        context: String? = null,
    ): ByteArray {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(guard, "session:$id")
            val env = session.seal(plaintext, theirBundleJson, context)
            val exp = session.exportSealed(key, guard)
            writeAtomic0600(sessionPath(id), exp.blob)
            env
        }
    }

    suspend fun loadSession(id: String, expected: SealedStateGuard): Pair<Session, SealedStateGuard> {
        require(id.isNotEmpty()) { "empty session id" }
        return mutex.withLock {
            checkOpen()
            bindSlot(expected, "session:$id")
            val blob = readSecureFile(sessionPath(id))
            Session.importSealed(cfg, key, blob, expected)
        }
    }

    override fun close() {
        if (!closed) {
            closed = true
            key.fill(0)
        }
    }

    override fun toString(): String = "<redacted>"
}
