plugins {
    kotlin("jvm") version "2.0.21"
    application
}

group = "dev.ap2p"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("net.java.dev.jna:jna:5.14.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.code.gson:gson:2.11.0")
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(21)
}

sourceSets {
    main {
        resources.srcDir("build/generated-resources/native")
    }
}

application {
    mainClass.set("ap2p.InteropPeerKt")
}

tasks.test {
    useJUnitPlatform()
    val nativeLib = file("build/native/libap2p_ffi.dylib")
    if (nativeLib.exists()) {
        systemProperty("uniffi.component.ap2p_ffi.libraryOverride", nativeLib.absolutePath)
    }
}
