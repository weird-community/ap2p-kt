package ap2p

import uniffi.ap2p_ffi.ffiEncodeInviteFragment
import uniffi.ap2p_ffi.ffiEncodeMultiInviteFragment
import uniffi.ap2p_ffi.ffiParseInviteFragment
import uniffi.ap2p_ffi.ffiParseMultiInviteFragment
import uniffi.ap2p_ffi.ffiScrubbedUrlWithoutFragment

data class InviteData(
    val secret: RoomSecret,
    val endpoints: List<String>,
)

fun encodeInviteFragment(secret: RoomSecret, param: String? = null): String =
    wrapFfi { ffiEncodeInviteFragment(secret.raw, param) }

fun encodeMultiInviteFragment(
    secret: RoomSecret,
    endpoints: List<String>,
    param: String? = null,
): String =
    wrapFfi { ffiEncodeMultiInviteFragment(secret.raw, endpoints, param) }

fun parseInviteFragment(fragment: String, param: String? = null): RoomSecret? =
    wrapFfi { ffiParseInviteFragment(fragment, param) }?.let(::RoomSecret)

fun parseMultiInviteFragment(fragment: String, param: String? = null): InviteData? {
    val raw = wrapFfi { ffiParseMultiInviteFragment(fragment, param) } ?: return null
    return try {
        val secret = wrapFfi { raw.takeSecret() }
        val endpoints = raw.endpoints()
        InviteData(RoomSecret(secret), endpoints)
    } finally {
        raw.dispose()
        raw.close()
    }
}

fun scrubbedUrlWithoutFragment(url: String): String =
    wrapFfi { ffiScrubbedUrlWithoutFragment(url) }
