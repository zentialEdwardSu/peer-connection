package com.betterhv.peer.android

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AndroidKeyStore protection for the Rust SDK's PKCS#8 identity. Each seal uses a fresh
 * GCM nonce. Missing keys and authentication errors propagate without creating a new identity.
 */
internal class AndroidIdentityProtection(private val alias: String) {
  fun protect(input: ByteArray): ByteArray = try {
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.ENCRYPT_MODE, key(create = true))
    cipher.updateAAD(DOMAIN)
    check(cipher.iv.size == IV_BYTES)
    cipher.iv + cipher.doFinal(input)
  } finally {
    input.fill(0)
  }

  fun unprotect(input: ByteArray): ByteArray {
    require(input.size >= IV_BYTES + 16)
    val cipher = Cipher.getInstance(TRANSFORMATION)
    cipher.init(Cipher.DECRYPT_MODE, key(create = false), GCMParameterSpec(128, input, 0, IV_BYTES))
    cipher.updateAAD(DOMAIN)
    return cipher.doFinal(input, IV_BYTES, input.size - IV_BYTES)
  }

  private fun key(create: Boolean): SecretKey = synchronized(KEY_LOCK) {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = store.getKey(alias, null)
    if (existing != null) return@synchronized existing as SecretKey
    check(create) { "Peer identity wrapping key is unavailable" }
    val spec = KeyGenParameterSpec.Builder(
      alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    ).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setKeySize(256).build()
    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
      .apply { init(spec) }.generateKey()
  }

  private companion object {
    val KEY_LOCK = Any()
    val DOMAIN = "peer-connection-v5/ed25519-pkcs8".encodeToByteArray()
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val IV_BYTES = 12
  }
}

/** A non-exportable AndroidKeyStore Ed25519 signer on devices with a supporting provider. */
class AndroidEd25519Signer private constructor(private val key: PrivateKey, spki: ByteArray) {
  private val publicKey = spki.copyOf()
  fun subjectPublicKeyInfo(): ByteArray = publicKey.copyOf()
  fun sign(message: ByteArray): ByteArray = Signature.getInstance("Ed25519").run {
    initSign(key)
    update(message)
    sign()
  }

  companion object {
    /** Reports provider or hardware errors to the caller if Ed25519 is unavailable. */
    @Synchronized
    fun open(alias: String): AndroidEd25519Signer {
      require(alias.isNotBlank())
      val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
      val existing = store.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
      if (existing != null) {
        require(existing.certificate.publicKey.encoded.hasEd25519Spki())
        return AndroidEd25519Signer(existing.privateKey, existing.certificate.publicKey.encoded)
      }
      check(!store.containsAlias(alias)) { "Alias already exists" }
      val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setDigests(KeyProperties.DIGEST_NONE).build()
      val generated = KeyPairGenerator.getInstance("Ed25519", "AndroidKeyStore")
        .apply { initialize(spec) }.generateKeyPair()
      require(generated.public.encoded.hasEd25519Spki())
      return AndroidEd25519Signer(generated.private, generated.public.encoded)
    }

    private fun ByteArray.hasEd25519Spki(): Boolean {
      val header = byteArrayOf(0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0)
      return size == header.size + 32 && copyOf(header.size).contentEquals(header)
    }
  }
}
