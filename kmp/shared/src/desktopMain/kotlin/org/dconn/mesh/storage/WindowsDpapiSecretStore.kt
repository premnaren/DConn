package org.dconn.mesh.storage

import com.sun.jna.platform.win32.Crypt32Util
import org.dconn.mesh.platform.PlatformLock
import org.dconn.mesh.platform.SecretStoreReadResult
import org.dconn.mesh.platform.SecretStoreSaveResult
import org.dconn.mesh.platform.SecureKeyStore
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Production Windows `SecureKeyStore` backed by Windows Data Protection API (DPAPI via JNA
 * `Crypt32Util`) bound to the current Windows user account and per-key AAD entropy.
 *
 * Fails closed when DPAPI is unavailable (including non-Windows hosts) or ciphertext is corrupted;
 * never writes plaintext secrets to preferences or ordinary files.
 */
class WindowsDpapiSecretStore(
    private val storageDir: File = defaultStorageDirectory(),
) : SecureKeyStore {

    companion object {
        private val FILE_MAGIC = byteArrayOf(0x44, 0x43, 0x44, 0x50) // "DCDP"
        private const val FILE_VERSION: Byte = 0x01
        private const val CRYPTPROTECT_UI_FORBIDDEN = 0x01

        fun isWindowsHost(): Boolean =
            System.getProperty("os.name").orEmpty().lowercase().contains("win")

        fun defaultStorageDirectory(): File {
            val localAppData = System.getenv("LOCALAPPDATA")
                ?: System.getProperty("user.home")
                ?: "."
            return File(File(localAppData, "DConn"), "dpapi_secrets_v1")
        }
    }

    private val lock = PlatformLock()

    override fun readSecret(key: String): SecretStoreReadResult = lock.withLock {
        if (!isWindowsHost()) {
            return@withLock SecretStoreReadResult.TemporarilyUnavailable
        }
        if (key.isBlank()) {
            return@withLock SecretStoreReadResult.Error("Key must not be blank")
        }

        val target = blobFileFor(key)
        if (!target.exists()) {
            return@withLock SecretStoreReadResult.NotFound
        }

        val wrapped = try {
            target.readBytes()
        } catch (e: Exception) {
            return@withLock SecretStoreReadResult.Error(e.message ?: "Failed reading DPAPI file")
        }

        if (wrapped.size <= FILE_MAGIC.size + 1) {
            return@withLock SecretStoreReadResult.Error("Truncated DPAPI blob")
        }
        for (i in FILE_MAGIC.indices) {
            if (wrapped[i] != FILE_MAGIC[i]) {
                return@withLock SecretStoreReadResult.Error("Invalid DPAPI blob magic")
            }
        }
        if (wrapped[FILE_MAGIC.size] != FILE_VERSION) {
            return@withLock SecretStoreReadResult.Error("Unsupported DPAPI blob version")
        }

        val ciphertext = wrapped.copyOfRange(FILE_MAGIC.size + 1, wrapped.size)
        return@withLock try {
            val plaintext = Crypt32Util.cryptUnprotectData(
                ciphertext,
                entropyForKey(key),
                CRYPTPROTECT_UI_FORBIDDEN,
                null,
            )
            SecretStoreReadResult.Success(plaintext)
        } catch (e: Throwable) {
            SecretStoreReadResult.Error(e.message ?: "Windows DPAPI unprotect failed")
        }
    }

    override fun saveSecret(data: ByteArray, key: String): SecretStoreSaveResult = lock.withLock {
        if (!isWindowsHost()) {
            return@withLock SecretStoreSaveResult.TemporarilyUnavailable
        }
        if (key.isBlank()) {
            return@withLock SecretStoreSaveResult.Error("Key must not be blank")
        }

        return@withLock try {
            ensureStorageDirectory()
            val protectedBytes = Crypt32Util.cryptProtectData(
                data,
                entropyForKey(key),
                CRYPTPROTECT_UI_FORBIDDEN,
                null,
                null,
            )
            val blob = ByteArray(FILE_MAGIC.size + 1 + protectedBytes.size)
            FILE_MAGIC.copyInto(blob, destinationOffset = 0)
            blob[FILE_MAGIC.size] = FILE_VERSION
            protectedBytes.copyInto(blob, destinationOffset = FILE_MAGIC.size + 1)

            writeAtomically(blobFileFor(key), blob)
            SecretStoreSaveResult.Success
        } catch (e: Throwable) {
            SecretStoreSaveResult.Error(e.message ?: "Windows DPAPI protect failed")
        }
    }

    override fun deleteSecret(key: String): Boolean = lock.withLock {
        if (key.isBlank()) return@withLock false
        return@withLock scrubAndDeleteFile(blobFileFor(key))
    }

    override fun deleteAllSecrets(): Boolean = lock.withLock {
        if (!storageDir.exists()) return@withLock true
        val files = storageDir.listFiles() ?: return@withLock false
        var allSucceeded = true
        for (file in files) {
            if (file.isFile && !scrubAndDeleteFile(file)) {
                allSucceeded = false
            }
        }
        allSucceeded
    }

    private fun ensureStorageDirectory() {
        if (!storageDir.exists() && !storageDir.mkdirs()) {
            throw IllegalStateException("Unable to create DPAPI storage directory")
        }
    }

    private fun blobFileFor(key: String): File {
        val digest = MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString(separator = "") { "%02x".format(it) }
        return File(storageDir, "$hex.dpapi")
    }

    private fun entropyForKey(key: String): ByteArray =
        "dconn-dpapi-v1:$key".toByteArray(Charsets.UTF_8)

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
