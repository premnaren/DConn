package org.dconn.mesh.security

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.math.ec.rfc8032.Ed25519
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Shared JVM/Android implementation of [CryptoProvider] backed by BouncyCastle `bcprov-jdk18on`
 * and standard JCA `SHA-256`/`HmacSHA256`/`SecureRandom`.
 */
object BouncyCastleCryptoProvider : CryptoProvider {
    private val rng = SecureRandom()

    override fun secureRandomBytes(count: Int): ByteArray {
        if (count <= 0) return ByteArray(0)
        return ByteArray(count).also { rng.nextBytes(it) }
    }

    override fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    override fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val resolvedSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, resolvedSalt, info))
        return ByteArray(outputLength).also { hkdf.generateBytes(it, 0, outputLength) }
    }

    override fun generateX25519PrivateKey(): ByteArray =
        X25519PrivateKeyParameters(rng).encoded

    override fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        return X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    }

    override fun x25519SharedSecret(localPrivateKey: ByteArray, remotePublicKey: ByteArray): ByteArray {
        require(localPrivateKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(remotePublicKey.size == 32) { "X25519 public key must be 32 bytes" }
        val priv = X25519PrivateKeyParameters(localPrivateKey, 0)
        val pub = X25519PublicKeyParameters(remotePublicKey, 0)
        val agreement = X25519Agreement()
        agreement.init(priv)
        return ByteArray(agreement.agreementSize).also { agreement.calculateAgreement(pub, it, 0) }
    }

    override fun generateEd25519PrivateKey(): ByteArray =
        Ed25519PrivateKeyParameters(rng).encoded

    override fun ed25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "Ed25519 private key must be 32 bytes" }
        return Ed25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    }

    override fun validateEd25519PublicKey(publicKey: ByteArray): Boolean {
        if (publicKey.size != 32) return false
        return try {
            Ed25519.validatePublicKeyFull(publicKey, 0)
        } catch (_: Exception) {
            false
        }
    }

    override fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray {
        require(privateKey.size == 32) { "Ed25519 private key must be 32 bytes" }
        val priv = Ed25519PrivateKeyParameters(privateKey, 0)
        val signer = Ed25519Signer()
        signer.init(true, priv)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    override fun ed25519Verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        return try {
            val pub = Ed25519PublicKeyParameters(publicKey, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, pub)
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    override fun chacha20Poly1305Encrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(key32.size == 32 && nonce12.size == 12)
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key32), 128, nonce12, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }

    override fun chacha20Poly1305Decrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(key32.size == 32 && nonce12.size == 12)
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key32), 128, nonce12, aad))
        val out = ByteArray(cipher.getOutputSize(ciphertextWithTag.size))
        val len = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }
}

actual fun platformCryptoProvider(): CryptoProvider = BouncyCastleCryptoProvider
