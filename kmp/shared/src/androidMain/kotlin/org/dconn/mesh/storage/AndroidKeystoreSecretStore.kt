package org.dconn.mesh.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import org.dconn.mesh.platform.SecureKeyStore
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.MessageDigest
import java.security.UnrecoverableKeyException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Production Android `SecureKeyStore` backed by `AndroidKeyStore` (AES-256-GCM wrapping key)
 * and device-local `context.noBackupFilesDir` (excluded from Auto Backup / cloud sync).
 *
 * Fails closed when `AndroidKeyStore` is locked, unavailable, or tampered with; never writes
 * plaintext secrets to SharedPreferences or ordinary files.
 */
class AndroidKeystoreSecretStore(
    context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    private val storageDir: File = File(context.noBackupFilesDir, "dconn_keystore_v1"),
) : SecureKeyStore {

    companion object {
        private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "org.dconn.mesh.keystore.wrapping.v1"
        private const val CIPHER_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val BLOB_VERSION: Byte = 0x01
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_BITS = 128
    }

    private val lock = PlatformLock()

    override fun readSecret(key: String): SecretStoreReadResult = lock.withLock {
        if (key.isBlank()) {
            return@withLock SecretStoreReadResult.Error("Key must not be blank")
        }

        val keyStore = try {
            loadAndroidKeyStore()
        } catch (_: UserNotAuthenticatedException) {
            return@withLock SecretStoreReadResult.AccessDenied
        } catch (_: KeyStoreException) {
            return@withLock SecretStoreReadResult.TemporarilyUnavailable
        } catch (e: Exception) {
            return@withLock SecretStoreReadResult.Error(e.message ?: "AndroidKeyStore unavailable")
        }

        val targetFile = blobFileFor(key)
        if (!targetFile.exists()) {
            return@withLock SecretStoreReadResult.NotFound
        }

        val rawBlob = try {
            targetFile.readBytes()
        } catch (e: Exception) {
            return@withLock SecretStoreReadResult.Error(e.message ?: "Failed reading keystore blob")
        }

        if (rawBlob.size < 2 + GCM_IV_LENGTH + 16) {
            return@withLock SecretStoreReadResult.Error("Truncated keystore blob")
        }
        if (rawBlob[0] != BLOB_VERSION) {
            return@withLock SecretStoreReadResult.Error("Unsupported keystore blob version: ${rawBlob[0]}")
        }
        val ivLen = rawBlob[1].toInt() and 0xFF
        if (ivLen != GCM_IV_LENGTH || rawBlob.size <= 2 + ivLen + 16) {
            return@withLock SecretStoreReadResult.Error("Invalid GCM IV metadata")
        }

        val iv = rawBlob.copyOfRange(2, 2 + ivLen)
        val ciphertext = rawBlob.copyOfRange(2 + ivLen, rawBlob.size)

        return@withLock try {
            val secretKey = (keyStore.getKey(keyAlias, null) as? SecretKey)
                ?: return@withLock SecretStoreReadResult.Error("AndroidKeyStore wrapping key missing for existing blob")

            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            cipher.updateAAD(aadForKey(key))
            val plaintext = cipher.doFinal(ciphertext)
            SecretStoreReadResult.Success(plaintext)
        } catch (_: UserNotAuthenticatedException) {
            SecretStoreReadResult.AccessDenied
        } catch (_: UnrecoverableKeyException) {
            SecretStoreReadResult.TemporarilyUnavailable
        } catch (_: AEADBadTagException) {
            SecretStoreReadResult.Error("GCM authentication failed; keystore blob modified or wrong key")
        } catch (e: GeneralSecurityException) {
            SecretStoreReadResult.Error(e.message ?: "Decryption failed")
        } catch (e: Exception) {
            SecretStoreReadResult.Error(e.message ?: "Keystore read failed")
        }
    }

    override fun saveSecret(data: ByteArray, key: String): SecretStoreSaveResult = lock.withLock {
        if (key.isBlank()) {
            return@withLock SecretStoreSaveResult.Error("Key must not be blank")
        }

        return@withLock try {
            ensureStorageDirectory()
            val keyStore = loadAndroidKeyStore()
            val secretKey = getOrCreateWrappingKey(keyStore)

            val cipher = Cipher.getInstance(CIPHER_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            cipher.updateAAD(aadForKey(key))
            val iv = cipher.iv ?: return@withLock SecretStoreSaveResult.Error("Missing Keystore GCM IV")
            if (iv.size != GCM_IV_LENGTH) {
                return@withLock SecretStoreSaveResult.Error("Unexpected Keystore IV length: ${iv.size}")
            }
            val ciphertext = cipher.doFinal(data)

            val blob = ByteArray(2 + iv.size + ciphertext.size)
            blob[0] = BLOB_VERSION
            blob[1] = iv.size.toByte()
            iv.copyInto(blob, destinationOffset = 2)
            ciphertext.copyInto(blob, destinationOffset = 2 + iv.size)

            writeAtomically(blobFileFor(key), blob)
            SecretStoreSaveResult.Success
        } catch (_: UserNotAuthenticatedException) {
            SecretStoreSaveResult.AccessDenied
        } catch (_: KeyStoreException) {
            SecretStoreSaveResult.TemporarilyUnavailable
        } catch (e: GeneralSecurityException) {
            SecretStoreSaveResult.Error(e.message ?: "AndroidKeyStore encryption failed")
        } catch (e: Exception) {
            SecretStoreSaveResult.Error(e.message ?: "Failed saving secret")
        }
    }

    override fun deleteSecret(key: String): Boolean = lock.withLock {
        if (key.isBlank()) return@withLock false
        val target = blobFileFor(key)
        return@withLock scrubAndDeleteFile(target)
    }

    override fun deleteAllSecrets(): Boolean = lock.withLock {
        var allSucceeded = true
        if (storageDir.exists()) {
            val files = storageDir.listFiles() ?: return@withLock false
            for (file in files) {
                if (file.isFile && !scrubAndDeleteFile(file)) {
                    allSucceeded = false
                }
            }
        }
        try {
            val keyStore = loadAndroidKeyStore()
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
        } catch (_: Exception) {
            allSucceeded = false
        }
        allSucceeded
    }

    private fun loadAndroidKeyStore(): KeyStore {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER)
        ks.load(null)
        return ks
    }

    private fun getOrCreateWrappingKey(keyStore: KeyStore): SecretKey {
        if (keyStore.containsAlias(keyAlias)) {
            val existing = keyStore.getKey(keyAlias, null) as? SecretKey
            if (existing != null) return existing
        }
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE_PROVIDER)
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    private fun ensureStorageDirectory() {
        if (!storageDir.exists() && !storageDir.mkdirs()) {
            throw IllegalStateException("Unable to create Android keystore blob directory")
        }
    }

    private fun blobFileFor(key: String): File {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString(separator = "") { "%02x".format(it) }
        return File(storageDir, "$hex.blob")
    }

    private fun aadForKey(key: String): ByteArray = "dconn-keystore-v1:$key".toByteArray(Charsets.UTF_8)

    private fun writeAtomically(target: File, content: ByteArray) {
        val temp = File(storageDir, "${target.name}.tmp")
        try {
            temp.writeBytes(content)
            try {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: Exception) {
                Files.move(
                    temp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            if (temp.exists()) {
                temp.delete()
            }
        }
    }

    private fun scrubAndDeleteFile(file: File): Boolean {
        if (!file.exists()) return true
        return try {
            val length = file.length().toInt().coerceIn(0, 1_048_576)
            if (length > 0) {
                file.writeBytes(ByteArray(length))
            }
            file.delete()
        } catch (_: Exception) {
            false
        }
    }
}
