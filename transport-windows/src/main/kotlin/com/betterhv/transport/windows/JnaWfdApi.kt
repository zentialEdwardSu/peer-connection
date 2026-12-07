package com.betterhv.transport.windows

import com.sun.jna.Memory
import com.sun.jna.NativeLibrary
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.LongByReference
import java.util.UUID

internal interface WfdApi {
  fun open(adapter: UUID): Long
  fun submit(context: Long, frame: ByteArray)
  fun poll(context: Long, timeoutMs: Int): ByteArray?
  fun close(context: Long)
}

internal class JnaWfdApi private constructor(library: NativeLibrary) : WfdApi {
  private val open = library.getFunction("pt_wfd_open")
  private val submit = library.getFunction("pt_wfd_submit")
  private val poll = library.getFunction("pt_wfd_poll")
  private val close = library.getFunction("pt_wfd_close")

  override fun open(adapter: UUID): Long {
    val token = LongByReference()
    checkStatus(open.invokeInt(arrayOf(WfdWire.ABI, WfdWire.guid(adapter), token)))
    if (token.value <= 0) wfdFailure(14, "Invalid wireless context token")
    return token.value
  }

  override fun submit(context: Long, frame: ByteArray) {
    Memory(frame.size.toLong()).use { buffer ->
      try {
        buffer.write(0, frame, 0, frame.size)
        checkStatus(submit.invokeInt(arrayOf(context, buffer, frame.size)))
      } finally {
        buffer.clear()
      }
    }
  }

  override fun poll(context: Long, timeoutMs: Int): ByteArray? {
    val used = IntByReference()
    Memory(WfdWire.LIMIT.toLong()).use { buffer ->
      try {
        val status = poll.invokeInt(arrayOf(context, timeoutMs, buffer, WfdWire.LIMIT, used))
        if (status == 6) return null
        checkStatus(status)
        if (used.value !in 40..WfdWire.LIMIT) wfdFailure(14, "Invalid wireless poll length")
        return buffer.getByteArray(0, used.value)
      } finally {
        buffer.clear()
      }
    }
  }

  override fun close(context: Long) {
    val result = close.invokeInt(arrayOf(context))
    if (result != 11) checkStatus(result)
  }

  private fun checkStatus(result: Int) {
    if (result != 0) wfdFailure(result, "Windows wireless request failed ($result)")
  }

  companion object {
    fun load(explicitPath: String? = System.getProperty("notelink.windows.library.path")): JnaWfdApi? {
      if (!System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) return null
      return runCatching {
        val native = NativeLibrary.getInstance(JnaWindowsNativeApi.resolveLibraryPath(explicitPath))
        val version = native.getFunction("pt_wfd_abi_version").invokeInt(emptyArray())
        if (version != WfdWire.ABI) null else JnaWfdApi(native)
      }.getOrNull()
    }
  }
}
