package com.betterhv.transport.android

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import com.betterhv.transport.core.discovery.PairedPeer
import com.betterhv.transport.core.TransportConfig
import com.betterhv.transport.core.TransportCrypto
import com.betterhv.transport.core.crypto.SessionKeys
import com.betterhv.transport.core.pairing.PairingOutcome
import com.betterhv.transport.core.session.PairingKey
import com.betterhv.transport.core.session.PairingKeyStore
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** App-level pairing. It intentionally does not create an Android Bluetooth bond. */
data class PairingStoreConfig(
  val prefsName: String = "peer_transport_pairing",
  val databaseName: String = "peer_transport_pairings.db",
  val keystoreAlias: String = "peer-transport-master-v1",
  val legacyPhoneId: String? = null,
)

class AndroidPairingStore(
  context: Context,
  private val config: PairingStoreConfig = PairingStoreConfig(),
  private val transportConfig: TransportConfig = TransportConfig.DEFAULT,
) : AutoCloseable {
  private val appContext = context.applicationContext
  private val prefs = appContext.getSharedPreferences(config.prefsName, Context.MODE_PRIVATE)
  private val database = PairingDatabase(appContext, config.databaseName).apply {
    setWriteAheadLoggingEnabled(true)
  }

  init {
    migrateLegacyPairing()
  }

  val localDeviceId: String get() = getOrCreateLocalDeviceId()

  val pairedClients: List<PairedPeer>
    get() = database.readableDatabase.query(
      TABLE,
      COLUMNS,
      null,
      null,
      null,
      null,
      "last_used_at DESC, paired_at DESC",
    ).use { cursor ->
      buildList {
        while (cursor.moveToNext()) {
          add(
            PairedPeer(
              id = cursor.getString(0),
              name = cursor.getString(1),
              pairedAt = cursor.getLong(2),
              identityHash = cursor.getString(3),
              lastUsedAt = cursor.getLong(4),
              legacy = cursor.getInt(5) != 0,
            )
          )
        }
      }
    }

  val pairedDevice: PairedPeer? get() = pairedClients.firstOrNull()

  fun pairedClient(deviceId: String): PairedPeer? = pairedClients.firstOrNull { it.id == deviceId }

  fun unpair(deviceId: String? = null) {
    val writable = database.writableDatabase
    if (deviceId == null) {
      writable.delete(TABLE, null, null)
    } else {
      writable.delete(TABLE, "device_id=?", arrayOf(deviceId))
    }
  }

  fun rename(deviceId: String, name: String): PairedPeer {
    val normalized = name.trim()
    require(normalized.isNotBlank()) { "Device name cannot be empty" }
    val current = requireNotNull(pairedClient(deviceId)) { "Paired device does not exist" }
    val values = ContentValues().apply { put("device_name", normalized) }
    check(database.writableDatabase.update(TABLE, values, "device_id=?", arrayOf(deviceId)) == 1)
    return current.copy(name = normalized)
  }

  fun markLastUsed(deviceId: String): PairedPeer {
    val current = requireNotNull(pairedClient(deviceId)) { "Paired device does not exist" }
    val now = System.currentTimeMillis()
    val values = ContentValues().apply { put("last_used_at", now) }
    check(database.writableDatabase.update(TABLE, values, "device_id=?", arrayOf(deviceId)) == 1)
    return current.copy(lastUsedAt = now)
  }

  /** Updates only the user-facing peer name while preserving the device ID and long-term key. */
  fun updatePairedPeerName(name: String): PairedPeer? = pairedDevice?.let { rename(it.id, name) }

  fun updatePairedPeerName(deviceId: String, name: String): PairedPeer = rename(deviceId, name)

  fun sharedKey(deviceId: String): ByteArray? = database.readableDatabase.query(
    TABLE,
    arrayOf("encrypted_secret"),
    "device_id=?",
    arrayOf(deviceId),
    null,
    null,
    null,
  ).use { cursor ->
    if (!cursor.moveToFirst()) null else decrypt(cursor.getString(0))
  }

  /**
   * Stores the result of an SRP pairing run. Re-pairing the same device replaces its key and keeps
   * its custom name; the full device id is known from the pairing exchange itself.
   */
  fun store(outcome: PairingOutcome): PairedPeer {
    require(outcome.psk.size == 32) { "Pairing key must be 32 bytes" }
    val now = System.currentTimeMillis()
    val existing = pairedClient(outcome.peerDeviceId)
    val value = PairedPeer(
      outcome.peerDeviceId,
      existing?.name ?: outcome.peerDeviceName,
      now,
      identityHash = identityHash(outcome.peerDeviceId),
      lastUsedAt = now,
    )
    upsert(value, encrypt(outcome.psk))
    return value
  }

  /** Resolves the PSK selected by a v4 record's key id. */
  fun pairingKeyStore(): PairingKeyStore = PairingKeyStore { keyId ->
    pairedClients.firstNotNullOfOrNull { client ->
      val key = runCatching { sharedKey(client.id) }.getOrNull() ?: return@firstNotNullOfOrNull null
      if (SessionKeys.keyId(key, transportConfig.kdfDomain) == keyId) PairingKey(client.id, key) else null
    }
  }

  override fun close() = database.close()

  private fun upsert(device: PairedPeer, encryptedSecret: String) {
    insert(database.writableDatabase, device, encryptedSecret, SQLiteDatabase.CONFLICT_REPLACE)
  }

  private fun insert(
    writable: SQLiteDatabase,
    device: PairedPeer,
    encryptedSecret: String,
    conflictAlgorithm: Int = SQLiteDatabase.CONFLICT_ABORT,
  ) {
    val values = ContentValues().apply {
      put("device_id", device.id)
      put("device_name", device.name)
      put("paired_at", device.pairedAt)
      put("identity_hash", device.identityHash)
      put("last_used_at", device.lastUsedAt)
      put("legacy", if (device.legacy) 1 else 0)
      put("encrypted_secret", encryptedSecret)
    }
    check(writable.insertWithOnConflict(TABLE, null, values, conflictAlgorithm) != -1L)
  }

  private fun migrateLegacyPairing() {
    if (prefs.getBoolean(KEY_MULTI_CLIENT_MIGRATED, false)) return
    val id = prefs.getString(KEY_PEER_ID, null)
    val secret = prefs.getString(KEY_SECRET, null)
    if (id != null && secret != null && pairedClient(id) == null) {
      val pairedAt = prefs.getLong(KEY_PAIRED_AT, System.currentTimeMillis())
      insert(
        database.writableDatabase,
        PairedPeer(
          id,
          prefs.getString(KEY_PEER_NAME, id) ?: id,
          pairedAt,
          identityHash = id.takeUnless { it == config.legacyPhoneId }?.let(::identityHash),
          lastUsedAt = pairedAt,
          legacy = id == config.legacyPhoneId,
        ),
        secret,
      )
    }
    prefs.edit {
      remove(KEY_PEER_ID)
        .remove(KEY_PEER_NAME)
        .remove(KEY_PAIRED_AT)
        .remove(KEY_SECRET)
        .putBoolean(KEY_MULTI_CLIENT_MIGRATED, true)
    }
  }

  @Synchronized
  private fun getOrCreateLocalDeviceId(): String = prefs.getString(KEY_LOCAL_ID, null)
    ?: UUID.randomUUID().toString().also { id ->
      prefs.edit { putString(KEY_LOCAL_ID, id) }
    }

  private fun masterKey(): SecretKey = synchronized(masterKeyLock) {
    val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (store.getKey(config.keystoreAlias, null) as? SecretKey)?.let { return it }
    return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
      init(
        KeyGenParameterSpec.Builder(
          config.keystoreAlias,
          KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
          .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
          .build(),
      )
      generateKey()
    }
  }

  private fun encrypt(bytes: ByteArray): String {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, masterKey())
    return Base64.encodeToString(cipher.iv + cipher.doFinal(bytes), Base64.NO_WRAP)
  }

  private fun decrypt(value: String): ByteArray {
    val packed = Base64.decode(value, Base64.NO_WRAP)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, masterKey(), GCMParameterSpec(128, packed.copyOfRange(0, 12)))
    return cipher.doFinal(packed.copyOfRange(12, packed.size))
  }

  private class PairingDatabase(context: Context, name: String) : SQLiteOpenHelper(context, name, null, 1) {
    override fun onCreate(db: SQLiteDatabase) {
      db.execSQL(
        """CREATE TABLE $TABLE(
                device_id TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                paired_at INTEGER NOT NULL,
                identity_hash TEXT,
                last_used_at INTEGER NOT NULL,
                legacy INTEGER NOT NULL DEFAULT 0,
                encrypted_secret TEXT NOT NULL
            )
        """.trimIndent()
      )
      db.execSQL("CREATE INDEX paired_clients_last_used ON $TABLE(last_used_at DESC)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
  }

  companion object {
    const val KEY_LOCAL_ID = "local_id"
    const val KEY_PEER_ID = "peer_id"
    const val KEY_PEER_NAME = "peer_name"
    const val KEY_PAIRED_AT = "paired_at"
    const val KEY_SECRET = "secret"
    private const val KEY_MULTI_CLIENT_MIGRATED = "multi_client_migrated_v1"
    private const val TABLE = "paired_clients"
    private val COLUMNS = arrayOf(
      "device_id",
      "device_name",
      "paired_at",
      "identity_hash",
      "last_used_at",
      "legacy",
    )
    private val masterKeyLock = Any()

    fun identityHash(deviceId: String): String = TransportCrypto.sha256(deviceId.encodeToByteArray())
      .copyOf(5)
      .joinToString("") { "%02x".format(it) }
  }
}
