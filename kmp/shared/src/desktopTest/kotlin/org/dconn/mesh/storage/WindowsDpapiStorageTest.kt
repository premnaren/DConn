package org.dconn.mesh.storage

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.dconn.mesh.TestClock
import org.dconn.mesh.identity.DynamicIdentityException
import org.dconn.mesh.identity.DynamicIdentityManager
import org.dconn.mesh.identity.IdentityDerivationService
import org.dconn.mesh.identity.decodeDConnHex
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class WindowsDpapiStorageTest {
    private fun locateVectorsFile(): File {
        val candidates = listOf(
            File("../test-vectors/dconn_vectors_v1.json"),
            File("../../test-vectors/dconn_vectors_v1.json"),
            File("test-vectors/dconn_vectors_v1.json"),
        )
        return candidates.firstOrNull { it.exists() }
            ?: error("Unable to locate test-vectors/dconn_vectors_v1.json from ${File(".").absolutePath}")
    }

    @Test
    fun externalJsonReferenceVectorsMatchBitForBit() {
        val jsonText = locateVectorsFile().readText()
        val root = Json.parseToJsonElement(jsonText).jsonObject
        val vectors = root.getValue("identityVectors").jsonArray
        assertEquals(7, vectors.size)

        for (entry in vectors) {
            val obj = entry.jsonObject
            val ki = obj.getValue("ki").jsonPrimitive.content.decodeDConnHex()!!
            val epoch = obj.getValue("epoch").jsonPrimitive.content.toULong()
            val expectedE8 = obj.getValue("e8").jsonPrimitive.content
            val expectedId = obj.getValue("id").jsonPrimitive.content
            val expectedWire = obj.getValue("wireID").jsonPrimitive.content

            val e8 = org.dconn.mesh.identity.EpochManager.encodeEpochBigEndian(epoch)
            assertEquals(expectedE8, e8.joinToString("") { "%02x".format(it) })

            val pseudo = IdentityDerivationService.deriveApplicationPseudonym(ki, epoch)
            val wire = IdentityDerivationService.deriveNetworkPresenceID(pseudo)
            assertEquals(expectedId, pseudo.hexString)
            assertEquals(expectedWire, wire.hexString)
        }

        val tx = root.getValue("transitionAndTagVectors").jsonObject
        val challengeCtx = IdentityDerivationService.challengeBindingContext(
            verifierNoiseStaticPublicKey = ByteArray(32) { 0x12 },
            challengeNonce = ByteArray(16) { 0x34 },
        )
        assertEquals(
            tx.getValue("challengeContextHex").jsonPrimitive.content,
            challengeCtx.joinToString("") { "%02x".format(it) },
        )

        val wireA100 = IdentityDerivationService.deriveNetworkPresenceID(
            IdentityDerivationService.deriveApplicationPseudonym(
                ByteArray(32) { (it + 1).toByte() },
                100uL,
            ),
        )
        val idA100 = IdentityDerivationService.deriveApplicationPseudonym(
            ByteArray(32) { (it + 1).toByte() },
            100uL,
        )
        val preimage = IdentityDerivationService.canonicalTransitionBindingMessage(
            epoch = 100uL,
            wirePresenceID = wireA100,
            applicationPseudonym = idA100,
            noiseStaticPublicKey = ByteArray(32) { 0x0A },
            bindingContext = challengeCtx,
        )
        val preimageDigest = org.dconn.mesh.security.platformCryptoProvider().sha256(preimage)
        assertEquals(
            tx.getValue("transitionPreimageSha256Hex").jsonPrimitive.content,
            preimageDigest.joinToString("") { "%02x".format(it) },
        )
    }

    @Test
    fun windowsDpapiSecretStorePersistsEncryptedSecretsAndFailsClosed() {
        val tempDir = Files.createTempDirectory("dconn-dpapi-test").toFile()
        try {
            val store = WindowsDpapiSecretStore(tempDir)
            if (!WindowsDpapiSecretStore.isWindowsHost()) {
                assertEquals(SecretStoreReadResult.TemporarilyUnavailable, store.readSecret("k1"))
                assertEquals(SecretStoreSaveResult.TemporarilyUnavailable, store.saveSecret(byteArrayOf(1, 2), "k1"))
                return
            }

            assertEquals(SecretStoreReadResult.NotFound, store.readSecret("missing"))

            val clock = TestClock(1_784_000_000_000L)
            val manager1 = DynamicIdentityManager(secretStore = store, clock = clock)
            val pub1 = manager1.longTermPublicIdentity
            val id1 = manager1.currentIdentity()

            // Verify raw secret files exist, are not plaintext JSON/raw key material
            val files = tempDir.listFiles()?.toList().orEmpty()
            assertTrue(files.size >= 4)
            for (f in files) {
                val content = f.readBytes()
                assertTrue(content.size > 5)
                assertFalse(
                    content.decodeToString().contains("lastIssuedEpoch"),
                    "Metadata secret must be DPAPI-encrypted on disk, not plaintext JSON",
                )
            }

            // Reload from persisted DPAPI store: must yield identical identity keys and pseudonyms
            val manager2 = DynamicIdentityManager(secretStore = store, clock = clock)
            assertEquals(pub1, manager2.longTermPublicIdentity)
            assertEquals(id1.applicationPseudonym, manager2.currentIdentity().applicationPseudonym)
            assertEquals(id1.networkPresenceID, manager2.currentIdentity().networkPresenceID)

            // Corrupting a persisted DPAPI blob must fail closed
            val firstBlob = files.first()
            val original = firstBlob.readBytes()
            val corrupted = original.copyOf()
            corrupted[corrupted.size - 1] = (corrupted[corrupted.size - 1].toInt() xor 0xFF).toByte()
            firstBlob.writeBytes(corrupted)
            assertFailsWith<DynamicIdentityException> {
                DynamicIdentityManager(secretStore = store, clock = clock)
            }
            firstBlob.writeBytes(original)

            // Panic wipe removes all DPAPI blobs from disk cleanly
            assertTrue(manager2.wipeAllIdentityMaterial())
            assertTrue(tempDir.listFiles().orEmpty().isEmpty())
            assertNotEquals(
                id1.applicationPseudonym,
                DynamicIdentityManager(secretStore = store, clock = clock).currentIdentity().applicationPseudonym,
            )
            assertTrue(store.deleteAllSecrets())
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
