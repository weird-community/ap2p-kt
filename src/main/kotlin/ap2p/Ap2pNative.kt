package ap2p

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

object Ap2pNative {
    private const val OVERRIDE_PROP = "uniffi.component.ap2p_ffi.libraryOverride"

    @Volatile
    private var loaded = false

    fun configure(absoluteLibraryPath: String) {
        val f = File(absoluteLibraryPath)
        require(f.isAbsolute && f.isFile) { "native library path must be an existing absolute file path" }
        synchronized(this) {
            System.setProperty(OVERRIDE_PROP, f.path)
            loaded = true
        }
    }

    private fun jnaPlatformPrefix(): String {
        val os = System.getProperty("os.name").lowercase()
        val arch = System.getProperty("os.arch").lowercase()
        val jnaOs = when {
            os.contains("mac") || os.contains("darwin") -> "darwin"
            os.contains("win") -> "win32"
            else -> "linux"
        }
        val jnaArch = when {
            arch == "aarch64" || arch == "arm64" -> "aarch64"
            arch == "amd64" || arch == "x86_64" -> "x86-64"
            else -> arch
        }
        return "$jnaOs-$jnaArch"
    }

    private fun extractBundledResource(): File {
        val prefix = jnaPlatformPrefix()
        val names = listOf("libap2p_ffi.dylib", "libap2p_ffi.so", "ap2p_ffi.dll")
        val cl = Ap2pNative::class.java.classLoader
        for (name in names) {
            val resPath = "$prefix/$name"
            val stream = cl.getResourceAsStream(resPath) ?: continue
            stream.use { input ->
                val dir = try {
                    Files.createTempDirectory(
                        "ap2p-ffi-",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))
                    ).toFile()
                } catch (_: UnsupportedOperationException) {
                    Files.createTempDirectory("ap2p-ffi-").toFile()
                }
                dir.deleteOnExit()
                val out = File(dir, name)
                out.outputStream().use { output -> input.copyTo(output) }
                out.deleteOnExit()
                return out
            }
        }
        throw UnsatisfiedLinkError("bundled native library not found on classpath for $prefix (set AP2P_FFI_LIB_DIR or $OVERRIDE_PROP to an absolute path)")
    }

    fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (loaded) return
            val existing = System.getProperty(OVERRIDE_PROP)
            if (!existing.isNullOrBlank()) {
                val f = File(existing)
                if (!f.isAbsolute) {
                    throw SecurityException("refusing relative $OVERRIDE_PROP path: $existing")
                }
                loaded = true
                return
            }
            val envDir = System.getenv("AP2P_FFI_LIB_DIR")
            if (!envDir.isNullOrBlank()) {
                val dir = File(envDir)
                if (!dir.isAbsolute) {
                    throw SecurityException("refusing relative AP2P_FFI_LIB_DIR path: $envDir")
                }
                val names = listOf("libap2p_ffi.dylib", "libap2p_ffi.so", "ap2p_ffi.dll")
                for (n in names) {
                    val f = File(dir, n)
                    if (f.isFile) {
                        System.setProperty(OVERRIDE_PROP, f.path)
                        loaded = true
                        return
                    }
                }
            }
            // Extract bundled classpath resource to an absolute temp path so JNA never
            // falls through to bare-name OS/cwd dynamic-linker search.
            val extracted = extractBundledResource()
            System.setProperty(OVERRIDE_PROP, extracted.absolutePath)
            loaded = true
        }
    }
}
