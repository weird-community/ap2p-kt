package ap2p

import com.google.gson.JsonObject
import uniffi.ap2p_ffi.*
import java.io.File
import java.util.Base64
import kotlin.test.*

private fun loadVec(name: String): JsonObject {
    val local = File("spec/vectors/$name")
    val path = if (local.isFile) local else File("../../spec/vectors/$name")
    return ap2pGson.fromJson(path.readText(), JsonObject::class.java)
}

private fun b64(s: String): ByteArray = Base64.getDecoder().decode(s)
private fun b64u(s: String): ByteArray = Base64.getUrlDecoder().decode(s)
private fun hexBytes(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

class VectorsTest {
    @BeforeTest
    fun init() {
        Ap2pNative.ensureLoaded()
    }

    @Test
    fun pqCryptoKit() {
        val v = loadVec("pq-cryptokit.json")
        assertContentEquals(b64(v.get("xwing_pub").asString), ffiXwingPublic(b64(v.get("xwing_seed").asString)))
        assertContentEquals(b64(v.get("xwing_ss").asString), ffiXwingDecaps(b64(v.get("xwing_seed").asString), b64(v.get("xwing_ct").asString)))
        assertContentEquals(b64(v.get("mlkem1024_pub").asString), ffiMlkem1024Public(b64(v.get("mlkem1024_seed").asString)))
        assertContentEquals(b64(v.get("mlkem1024_ss").asString), ffiMlkem1024Decaps(b64(v.get("mlkem1024_seed").asString), b64(v.get("mlkem1024_ct").asString)))
    }

    @Test
    fun padding() {
        val v = loadVec("padding.json")
        for (el in v.getAsJsonArray("cases")) {
            val c = el.asJsonObject
            val inLen = c.get("input_len").asInt
            assertEquals(c.get("padded_len").asLong.toULong(), ffiPaddedLength(inLen.toULong()))
            val sample = c.get("sample_hex")?.takeIf { !it.isJsonNull }?.asString
            if (sample != null) {
                val data = ByteArray(inLen) { ((0x31 + it) and 0xff).toByte() }
                assertEquals(sample, toHex(ffiPad(data)))
                assertContentEquals(data, ffiUnpad(hexBytes(sample)))
            }
        }
        for (n in v.getAsJsonArray("invalid_lengths")) {
            assertNull(ffiUnpad(ByteArray(n.asInt) { 0x80.toByte() }))
        }
    }

    @Test
    fun roomAndReplay() {
        val v = loadVec("room.json")
        val sec = RoomSecret.fromBase64Url(v.get("secret_b64url").asString)
        val ids = mutableSetOf<String>()
        for (el in v.getAsJsonArray("derivations")) {
            val d = el.asJsonObject
            val cfg = NamespaceConfig(d.get("namespace").asString)
            val rid = deriveRoomId(sec, cfg)
            assertEquals(d.get("room_id").asString, rid)
            assertEquals(d.get("pubsub_topic").asString, ffiDerivePubsubTopic(sec.raw, cfg.raw))
            assertEquals(d.get("mailbox_room_id_static").asString, ffiDeriveMailboxRoomId(sec.raw, cfg.raw, "static"))
            assertEquals(d.get("k_sig_a_hex").asString, toHex(ffiDeriveSigKey(sec.raw, cfg.raw, v.get("peer_a").asString)))
            ids.add(rid)
        }
        assertEquals(v.getAsJsonArray("derivations").size(), ids.size)
        val c = v.getAsJsonObject("control")
        val cfg = NamespaceConfig(c.get("namespace").asString)
        val kSig = ffiDeriveSigKey(sec.raw, cfg.raw, c.get("from").asString)
        val rw = FfiReplayWindow()
        assertNotNull(rw.openControl(cfg.raw, c.get("room_id").asString, c.get("from").asString, c.get("to").asString, kSig, c.get("hello_envelope").asString, 32u))
        assertNull(rw.openControl(cfg.raw, c.get("room_id").asString, c.get("from").asString, c.get("to").asString, kSig, c.get("hello_envelope").asString, 32u))
        assertNotNull(rw.openControl(cfg.raw, c.get("room_id").asString, c.get("from").asString, c.get("to").asString, kSig, c.get("restart_envelope").asString, 32u))
    }

    @Test
    fun senderKeys() {
        val v = loadVec("sender-keys.json")
        val cfg = NamespaceConfig(v.get("namespace").asString)
        val kem = FfiEphemeralRoomKem.fromSeed(b64u(v.get("receiver_rk_seed_b64url").asString))
        val rx = FfiInboundSenderKey.unwrapSkey(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("to").asString, kem, ap2pGson.toJson(v.get("skey")))
        assertEquals(v.get("msg0_plaintext").asString, String(rx.openDataJson(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("msg0_envelope").asString)!!))
        assertEquals(v.get("msg3_plaintext").asString, String(rx.openDataJson(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("msg3_envelope").asString)!!))
        assertEquals(v.get("msg1_plaintext").asString, String(rx.openDataJson(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("msg1_envelope").asString)!!))
        assertNull(rx.openDataJson(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("msg1_envelope").asString))
        assertEquals(v.get("bin_plaintext_hex").asString, toHex(rx.openDataBinary(cfg.raw, v.get("room_id").asString, v.get("from").asString, hexBytes(v.get("bin_envelope_hex").asString))!!))
        val late = FfiInboundSenderKey.unwrapSkey(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("to").asString, kem, ap2pGson.toJson(v.get("late_skey")))
        assertNull(late.openDataJson(cfg.raw, v.get("room_id").asString, v.get("from").asString, v.get("msg0_envelope").asString))
    }

    @Test
    fun mailboxRotation() {
        val v = loadVec("mailbox-rotation.json")
        val cfg = NamespaceConfig(v.get("namespace").asString)
        val sec = RoomSecret.fromBase64Url(v.get("secret_b64url").asString)
        val midday = v.get("midday_unix_s").asLong.toULong()
        val nearMid = v.get("near_midnight_unix_s").asLong.toULong()
        assertEquals(v.get("daily_bucket").asString, ffiMailboxBucketForWrite(midday, "daily_utc", 3u))
        assertEquals(ap2pGson.toJson(v.get("midday_read_buckets")), ffiMailboxBucketsForReadJson(midday, "daily_utc", 3u))
        assertEquals(ap2pGson.toJson(v.get("midnight_read_buckets")), ffiMailboxBucketsForReadJson(nearMid, "daily_utc", 2u))
        val bucket = v.get("daily_bucket").asString
        assertEquals(v.get("daily_mailbox_room_id").asString, ffiDeriveMailboxRoomId(sec.raw, cfg.raw, bucket))
        assertEquals(v.get("static_mailbox_room_id").asString, ffiDeriveMailboxRoomId(sec.raw, cfg.raw, "static"))
        val kMbx = ffiDeriveMailboxKey(sec.raw, cfg.raw, bucket)
        val blob = ffiSealMailboxBlob(cfg.raw, v.get("daily_mailbox_room_id").asString, kMbx, hexBytes(v.get("iv_hex").asString), v.get("inner_json").asString)
        assertEquals(v.get("blob_hex").asString, toHex(blob))
        assertNotNull(ffiOpenMailboxBlob(cfg.raw, v.get("daily_mailbox_room_id").asString, kMbx, blob, 32u))
    }

    @Test
    fun identityAndInvites() {
        val v = loadVec("identity.json")
        val cfg = NamespaceConfig(v.get("namespace").asString)
        assertEquals(ap2pGson.toJson(v.get("emoji64")), ffiEmoji64Json())
        val id = HybridIdentity.fromSeedBase64Url(v.get("identity_seed_b64url").asString, cfg)
        val fp = id.fingerprint()
        assertEquals(v.get("fingerprint_hex").asString, fp.hex)
        assertEquals(v.get("fingerprint_emoji").asString, fp.emoji)
        val rkB64 = v.get("rk_b64url").asString
        assertNotNull(ffiVerifyIdentityAssertion(cfg.raw, v.get("room_id").asString, v.get("peer_id").asString, rkB64, ap2pGson.toJson(v.get("assertion"))))
        val bad = v.getAsJsonObject("assertion").deepCopy()
        bad.addProperty("mldsa_sig", "AAAA" + bad.get("mldsa_sig").asString.drop(4))
        assertNull(ffiVerifyIdentityAssertion(cfg.raw, v.get("room_id").asString, v.get("peer_id").asString, rkB64, ap2pGson.toJson(bad)))
        val sec = RoomSecret.fromBase64Url(v.get("invite_secret_b64url").asString)
        assertEquals(v.get("invite_bare").asString, encodeInviteFragment(sec))
        assertEquals(v.get("invite_named_k").asString, encodeInviteFragment(sec, "k"))
        assertEquals(v.get("invite_secret_b64url").asString, parseInviteFragment(v.get("invite_named_k").asString, "k")!!.toBase64Url())
    }

    @Test
    fun chunking() {
        val v = loadVec("chunking.json")
        val payload = ByteArray(v.get("payload_len").asInt) { (it % 251).toByte() }
        val chunks = ap2pGson.fromJson(ffiSplitIntoChunksJson(v.get("enc").asString, payload, v.get("slice_size").asLong.toULong()), com.google.gson.JsonArray::class.java)
        assertEquals(v.get("chunk_count").asInt, chunks.size())
        val re = FfiChunkReassembler(8u, (8 * 1024 * 1024).toULong(), 60_000u)
        fun push(now: ULong, o: JsonObject) = ap2pGson.fromJson(re.pushJson(now, ap2pGson.toJson(o)), JsonObject::class.java)
        assertEquals("pending", push(1000u, chunks[2].asJsonObject).get("status").asString)
        assertEquals("duplicate", push(1001u, chunks[2].asJsonObject).get("status").asString)
        assertEquals("pending", push(1002u, chunks[0].asJsonObject).get("status").asString)
        val done = push(1003u, chunks[1].asJsonObject)
        assertEquals("complete", done.get("status").asString)
        assertEquals(v.get("chunk_id").asString, done.get("id").asString)
        assertContentEquals(payload, b64(done.get("payload_b64").asString))
        push(1010u, chunks[0].asJsonObject)
        val bad = chunks[0].asJsonObject.deepCopy()
        bad.addProperty("d", Base64.getEncoder().encodeToString("conflict".toByteArray()))
        val drop = push(1011u, bad)
        assertEquals("dropped", drop.get("status").asString)
        assertEquals("conflict", drop.get("reason").asString)
    }

    @Test
    fun ipPrivacy() {
        val v = loadVec("ip-privacy.json")
        val c = v.getAsJsonObject("candidates")
        assertEquals(c.get("host_v4_dropped").asBoolean, scrubIceCandidate("candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host", false) == null)
        assertEquals(c.get("srflx_v4_dropped").asBoolean, scrubIceCandidate("candidate:2 1 udp 1686052607 203.0.113.9 54322 typ srflx raddr 192.168.1.42 rport 54321", false) == null)
        assertEquals(c.get("relay_v4_out").asString, scrubIceCandidate(c.get("relay_v4_in").asString, false))
        assertEquals(c.get("relay_v6_out").asString, scrubIceCandidate(c.get("relay_v6_in").asString, false))
        val sdp = v.getAsJsonObject("sdp")
        assertEquals(sdp.get("sanitized_relay_only").asString, sanitizeAndValidateSdp(sdp.get("raw").asString, false))
        assertEquals(sdp.get("weak_hash_rejected").asBoolean, sanitizeAndValidateSdp(sdp.get("raw").asString.replace("a=fingerprint:sha-256", "a=fingerprint:sha-1"), false) == null)
        val m = v.getAsJsonObject("mesh")
        val mems = m.getAsJsonArray("members")
        val maxD = m.get("max_direct_peers").asInt.toUInt()
        assertEquals(m.get("pair_0_1_allowed").asBoolean, ffiAllowsDirectInMesh(mems[0].asString, mems[1].asString, ap2pGson.toJson(mems), maxD))
        assertEquals(m.get("pair_0_2_allowed").asBoolean, ffiAllowsDirectInMesh(mems[0].asString, mems[2].asString, ap2pGson.toJson(mems), maxD))
    }

    @Test
    fun sessionSealed() {
        val v = loadVec("session.json")
        val cfg = NamespaceConfig(v.get("namespace").asString)
        val bobB = PrivateBundle.fromSeeds(b64u(v.get("bob_kx_seed_b64url").asString), b64u(v.get("bob_xw_seed_b64url").asString), b64u(v.get("bob_mk_seed_b64url").asString))
        val bobId = ap2pGson.toJson(v.getAsJsonObject("bob_public_bundle").get("id"))
        val startEnv = b64(v.get("start_envelope_b64").asString)
        val (bob, pt) = checkNotNull(Session.accept(cfg, bobB, startEnv, v.get("context").asString, bobId))
        assertEquals(v.get("start_plaintext").asString, String(pt))
        assertEquals(v.get("session_hash_hex").asString, toHex(bob.sessionHash()))
        val wantSn = v.getAsJsonArray("safety_number_ana").joinToString(" ") { it.asString }
        assertEquals(wantSn, bob.safetyNumber())
        val bad = startEnv.copyOf().also { it[50] = (it[50].toInt() xor 0xff).toByte() }
        assertNull(Session.accept(cfg, bobB, bad, v.get("context").asString, bobId))
        val storageKey = ByteArray(32) { ((0xaa + it) and 0xff).toByte() }
        val gen = v.get("sealed_state_gen").asLong.toULong()
        val tok = hexBytes(v.get("sealed_state_token_hex").asString)
        val blob = hexBytes(v.get("sealed_state_hex").asString)
        val exp = SealedStateGuard.withExpected(gen, tok)
        val (ana, _) = Session.importSealed(cfg, storageKey, blob, exp)
        val ongoing = b64(v.get("ongoing_envelope_b64").asString)
        assertTrue(ana.matchesHeaderTag(ongoing))
        val o1 = ana.open(ongoing)
        assertTrue(o1 is SessionOpenOutcome.Opened && String(o1.plaintext) == v.get("ongoing_plaintext").asString)
        assertTrue(ana.open(ongoing) is SessionOpenOutcome.Again)
        val higher = SealedStateGuard.withExpected(gen + 1u, tok)
        assertFailsWith<Ap2pException> { Session.importSealed(cfg, storageKey, blob, higher) }
    }

    @Test
    fun delegationAndRevocation() {
        val v = loadVec("delegation.json")
        val cfg = NamespaceConfig(v.get("namespace").asString)
        val wantSn = v.getAsJsonArray("pairing_safety_number").map { it.asString }
        assertEquals(
            wantSn,
            pairingSafetyNumber(
                cfg,
                b64u(v.get("root_ed_pub_b64url").asString),
                b64u(v.get("root_mldsa_pub_b64url").asString),
                ap2pGson.toJson(v.get("device1_link_request")),
            ),
        )
        val nowS = v.get("now_unix_s").asLong.toULong()
        val expS = v.get("expires_at").asLong.toULong()
        val cert1 = ap2pGson.toJson(v.get("cert1"))
        val cert2 = ap2pGson.toJson(v.get("cert2"))
        val cert2RoomOnly = ap2pGson.toJson(v.get("cert2_room_only"))
        val rootHex = v.getAsJsonObject("root_fingerprint").get("hex").asString
        val dev1Hex = v.getAsJsonObject("device1_fingerprint").get("hex").asString
        val info = checkNotNull(verifyDelegationCert(cfg, cert1, CAP_ROOM, nowS))
        assertEquals(rootHex, info.root.hex)
        assertEquals(dev1Hex, info.device.hex)
        assertNull(verifyDelegationCert(cfg, cert1, CAP_ROOM, expS))
        assertNull(verifyDelegationCert(cfg, cert2RoomOnly, CAP_SESSION, nowS))

        val rev1 = ap2pGson.toJson(v.get("revoke_device1"))
        val revFloor3 = ap2pGson.toJson(v.get("revoke_floor_3"))
        assertEquals(rootHex, verifyRevocationTombstone(cfg, rev1)?.hex)

        val store = RevocationStore()
        assertTrue(store.ingestJson(cfg, rev1))
        assertFalse(store.ingestJson(cfg, rev1))
        assertTrue(store.isCertRevokedJson(cfg, cert1))
        assertFalse(store.isCertRevokedJson(cfg, cert2))
        assertTrue(store.ingestJson(cfg, revFloor3))
        assertEquals(3uL, store.minValidSerial(rootHex))
        assertTrue(store.isCertRevokedJson(cfg, cert2))
        assertFalse(store.ingestJson(cfg, rev1))
        assertEquals(3uL, store.minValidSerial(rootHex))

        val bobB = PrivateBundle.fromSeeds(
            b64u(v.get("bob_kx_seed_b64url").asString),
            b64u(v.get("bob_xw_seed_b64url").asString),
            b64u(v.get("bob_mk_seed_b64url").asString),
        )
        val bobId = ap2pGson.toJson(v.getAsJsonObject("bob_public_bundle").get("id"))
        val env = b64(v.get("session_start_envelope_b64").asString)
        val (sess, pt) = checkNotNull(Session.accept(cfg, bobB, env, v.get("session_context").asString, bobId, nowS))
        assertEquals("hello delegated", String(pt))
        assertEquals(v.getAsJsonArray("session_safety_number").map { it.asString }, sess.safetyNumberGroups())
        assertEquals(rootHex, sess.peerIdentity()?.hex)
        assertEquals(dev1Hex, sess.peerDelegation()?.device?.hex)
        assertNull(Session.accept(cfg, bobB, env, v.get("session_context").asString, bobId, nowS, store))

        val opened = checkNotNull(
            ffiOpenMailboxBlob(
                cfg.raw,
                v.get("mailbox_room_id").asString,
                b64(v.get("mailbox_key_b64").asString),
                hexBytes(v.get("mailbox_revoke_blob_hex").asString),
                32u,
            )
        )
        val parsed = ap2pGson.fromJson(opened, JsonObject::class.java)
        assertEquals("revoke", parsed.get("kind").asString)
        assertEquals(
            v.getAsJsonObject("revoke_device1").get("rev_seq").asLong,
            parsed.getAsJsonObject("tombstone").get("rev_seq").asLong,
        )
        sess.close()
        bobB.close()
        store.close()
        cfg.close()
    }

    @Test
    fun sframeMediaVectors() {
        val v = loadVec("sframe-media.json")
        val epoch = hexBytes(v.get("epoch_hex").asString)
        val kidHex = sframeMakeKid(epoch, 2u, 7u)
        val parts = sframeSplitKid(kidHex)
        assertTrue(parts.epoch.contentEquals(epoch))
        assertEquals(2u, parts.ratchetStep)
        assertEquals(7u.toUByte(), parts.streamSlot)
        val smallHdr = sframeEncodeHeader("0000000000000003", "0000000000000005")
        assertEquals(v.get("header_small_hex").asString, smallHdr.joinToString("") { "%02x".format(it) })
        val largeHdr = sframeEncodeHeader(kidHex, "0000000001000000")
        assertEquals(v.get("header_large_hex").asString, largeHdr.joinToString("") { "%02x".format(it) })
        val dec = sframeDecodeHeader(largeHdr)!!
        assertEquals(kidHex, dec.kidHex)
        assertEquals("0000000001000000", dec.ctrHex)
        listOf(
            byteArrayOf(0x80.toByte(), 0x03),
            byteArrayOf(0x90.toByte(), 0x00, 0x08),
            byteArrayOf(0x08, 0x05),
            byteArrayOf(0x09, 0x00, 0x08),
        ).forEach { bad ->
            assertNull(sframeDecodeHeader(bad))
        }
    }
}
