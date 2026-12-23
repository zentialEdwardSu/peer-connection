package io.peerconnection.transferdemo

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

internal data class TransferRecord(val name: String, val size: Long, val peer: String, val direction: String, val time: Long, val result: String)

internal class TransferHistory(context: Context) : SQLiteOpenHelper(context.applicationContext, "mercury-history.db", null, 1) {
    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE transfers (id TEXT PRIMARY KEY, name TEXT NOT NULL, size INTEGER NOT NULL, peer TEXT NOT NULL, direction TEXT NOT NULL, time INTEGER NOT NULL, result TEXT NOT NULL)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    fun record(offer: BookOffer, peer: String, sending: Boolean, outcome: BookOutcome?) {
        writableDatabase.insertWithOnConflict("transfers", null, ContentValues().apply {
            put("id", offer.id)
            put("name", offer.name)
            put("size", offer.size)
            put("peer", peer)
            put("direction", if (sending) "发送" else "接收")
            put("time", System.currentTimeMillis())
            put("result", when (outcome?.state) {
                BookState.SAVED -> "已保存"
                BookState.CANCELLED -> "已取消"
                BookState.FAILED -> outcome.error?.let(::readable) ?: "失败"
                else -> "保存结果待核实"
            })
        }, SQLiteDatabase.CONFLICT_IGNORE)
    }

    fun records(): List<TransferRecord> = readableDatabase.rawQuery(
        "SELECT name,size,peer,direction,time,result FROM transfers ORDER BY time DESC", null
    ).use { c ->
        buildList {
            while (c.moveToNext()) add(TransferRecord(c.getString(0), c.getLong(1), c.getString(2), c.getString(3), c.getLong(4), c.getString(5)))
        }
    }

    fun clear() { writableDatabase.delete("transfers", null, null) }
}
