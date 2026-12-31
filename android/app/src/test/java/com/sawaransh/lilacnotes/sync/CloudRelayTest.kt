package com.sawaransh.lilacnotes.sync

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec

class CloudRelayTest {

    private val testKeyHex = "a".repeat(64)
    private val testKey = SecretKeySpec(
        testKeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
        "AES"
    )

    @Test
    fun deriveItemKeyMatchesSha256OfKeyAndNoteId() {
        val id1 = "11111111-1111-4111-8111-111111111111"
        val id2 = "22222222-2222-4222-8222-222222222222"

        val k1 = deriveItemKey(testKeyHex, id1)
        val k2 = deriveItemKey(testKeyHex, id2)

        assertTrue(k1.matches(Regex("[0-9a-f]{64}")))
        assertEquals(digest("$testKeyHex:$id1".toByteArray(Charsets.UTF_8)), k1)
        assertNotEquals(k1, k2)
    }

    @Test
    fun aesGcmRoundTripAndTamperRejection() {
        val plain = """{"schema":2,"note":{"id":"11111111-1111-4111-8111-111111111111","rev":3}}"""
            .toByteArray(Charsets.UTF_8)
        val box = sealAesGcm(testKey, plain, 4 * 1024 * 1024)
        val opened = openAesGcm(testKey, box, 4 * 1024 * 1024)
        assertArrayEquals(plain, opened)

        // Flip a character in the ciphertext and confirm AEAD rejects it.
        val tampered = box.substring(0, box.length - 4) +
            (if (box[box.length - 4] == 'A') 'B' else 'A') +
            box.substring(box.length - 3)
        var rejected = false
        try {
            openAesGcm(testKey, tampered, 4 * 1024 * 1024)
        } catch (_: AEADBadTagException) {
            rejected = true
        }
        assertTrue("Tampered ciphertext must fail authentication", rejected)
    }

    @Test(expected = LibraryTooLarge::class)
    fun sealRejectsPayloadsOverLimit() {
        sealAesGcm(testKey, ByteArray(1025), 1024)
    }

    @Test
    fun idsNeedingUploadOnlySelectsChangedActiveNotes() {
        val idUnchanged = "11111111-1111-4111-8111-111111111111"
        val idEdited = "22222222-2222-4222-8222-222222222222"
        val idNew = "33333333-3333-4333-8333-333333333333"
        val idDeleted = "44444444-4444-4444-8444-444444444444"

        val previous = mapOf(
            idUnchanged to ManifestEntry(rev = 2, deleted = false),
            idEdited to ManifestEntry(rev = 1, deleted = false),
            idDeleted to ManifestEntry(rev = 1, deleted = false)
        )
        val current = mapOf(
            idUnchanged to ManifestEntry(rev = 2, deleted = false),
            idEdited to ManifestEntry(rev = 2, deleted = false),
            idNew to ManifestEntry(rev = 1, deleted = false),
            idDeleted to ManifestEntry(rev = 2, deleted = true)
        )

        assertEquals(setOf(idEdited, idNew), idsNeedingUpload(current, previous))
        // Upgrading from v1 (no previous manifest) uploads all active notes, skipping tombstones.
        assertEquals(setOf(idUnchanged, idEdited, idNew), idsNeedingUpload(current, null))
    }
}
