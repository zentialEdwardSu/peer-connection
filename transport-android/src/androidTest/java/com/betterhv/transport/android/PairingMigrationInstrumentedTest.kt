@file:Suppress("ApplySharedPref")

package com.betterhv.transport.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PairingMigrationInstrumentedTest {
  private val config = PairingStoreConfig(
    "betterhv_transfer_pairing", "notelink_pairings.db", "betterhv-transfer-master-v1", "betterhv-phone",
  )
  private val context: Context = ApplicationProvider.getApplicationContext()

  @Before fun reset() {
    context.deleteDatabase(config.databaseName)
    context.getSharedPreferences(config.prefsName, Context.MODE_PRIVATE).edit(commit = true) { clear() }
  }

  @After fun cleanUp() = reset()

  @Test fun legacySinglePairingMigratesWithoutChangingSecret() {
    val secret = ByteArray(32) { (it * 3).toByte() }
    context.getSharedPreferences(config.prefsName, Context.MODE_PRIVATE).edit(commit = true) {
      putString(AndroidPairingStore.KEY_LOCAL_ID, "note-id")
        .putString(AndroidPairingStore.KEY_PEER_ID, config.legacyPhoneId)
        .putString(AndroidPairingStore.KEY_PEER_NAME, "Legacy peer")
        .putLong(AndroidPairingStore.KEY_PAIRED_AT, 1234L)
        .putString(AndroidPairingStore.KEY_SECRET, encryptLikeLegacyApp(secret))
      }

    val controller = AndroidPairingStore(context, config)
    val migrated = controller.pairedClients.single()
    assertEquals(config.legacyPhoneId, migrated.id)
    assertEquals(1234L, migrated.pairedAt)
    assertTrue(migrated.legacy)
    assertArrayEquals(secret, controller.sharedKey(migrated.id))
  }

  private fun encryptLikeLegacyApp(value: ByteArray): String {
    val key = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
      init(KeyGenParameterSpec.Builder(
        "betterhv-transfer-master-v1",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
      ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .build())
      generateKey()
    }
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return Base64.encodeToString(cipher.iv + cipher.doFinal(value), Base64.NO_WRAP)
  }
}
