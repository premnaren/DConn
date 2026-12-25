package org.dconn.mesh.security

/**
 * Audited cryptographic primitives contract for `commonMain`.
 * Implemented cleanly without custom cryptography via BouncyCastle on Android & Desktop JVM.
 */
interface CryptoProvider {
    fun secureRandomBytes(count: Int): ByteArray
    fun sha256(data: ByteArray): ByteArray
    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray = ByteArray(0), info: ByteArray, outputLength: Int = 32): ByteArray

    fun generateX25519PrivateKey(): ByteArray
    fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray
    fun x25519SharedSecret(localPrivateKey: ByteArray, remotePublicKey: ByteArray): ByteArray

    fun generateEd25519PrivateKey(): ByteArray
    fun ed25519PublicFromPrivate(privateKey: ByteArray): ByteArray
    fun validateEd25519PublicKey(publicKey: ByteArray): Boolean
    fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray
    fun ed25519Verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean

    fun chacha20Poly1305Encrypt(key32: ByteArray, nonce12: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray
    fun chacha20Poly1305Decrypt(key32: ByteArray, nonce12: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray
}

expect fun platformCryptoProvider(): CryptoProvider
