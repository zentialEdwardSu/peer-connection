package io.peerconnection.bluetoothsmoke

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.os.Build
import android.os.SystemClock
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import java.io.DataInputStream
import java.io.OutputStream
import java.util.UUID
import java.util.concurrent.FutureTask
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

internal object SmokeProtocol {
    const val SIZE = 1_048_576
    const val BUFFER_SIZE = 32 * 1024
    const val UP_MULTIPLIER = 31
    const val UP_OFFSET = 17
    const val DOWN_MULTIPLIER = 13
    const val DOWN_OFFSET = 53
    fun pattern(index: Int, multiplier: Int, offset: Int) = ((index * multiplier + offset) % 251).toByte()
}

/** Measures the secure RFCOMM socket without framing or SDK buffering. */
internal object NativeRfcommProbe {
    private val service = UUID.fromString("f071acfa-53db-4c64-86fe-848743cd7b19")

    data class Timing(val connectMillis: Long, val uploadNanos: Long, val downloadNanos: Long)

    @SuppressLint("MissingPermission")
    suspend fun run(context: Context, address: String, simultaneous: Boolean): Timing = withTimeout(120_000) {
        require(BluetoothAdapter.checkBluetoothAddress(address))
        suspendCancellableCoroutine { result ->
            val openSocket = AtomicReference<BluetoothSocket>()
            result.invokeOnCancellation {
                openSocket.getAndSet(null)?.let { socket ->
                    thread(isDaemon = true, name = "rfcomm-benchmark-close") { runCatching { socket.close() } }
                }
            }
            thread(isDaemon = true, name = "rfcomm-benchmark") {
                val timing = runCatching {
                    val adapter = checkNotNull(context.getSystemService(BluetoothManager::class.java)?.adapter)
                    val device = adapter.getRemoteDevice(address)
                    val bonded = if (Build.VERSION.SDK_INT >= 37) {
                        device.getBondStatus(BluetoothDevice.TRANSPORT_BREDR) != null
                    } else {
                        device.bondState == BluetoothDevice.BOND_BONDED
                    }
                    check(bonded)
                    val socket = device.createRfcommSocketToServiceRecord(service)
                    openSocket.set(socket)
                    try {
                        check(result.isActive)
                        val started = SystemClock.elapsedRealtime()
                        socket.connect()
                        val connected = SystemClock.elapsedRealtime() - started
                        val (up, down) = exchange(socket, simultaneous)
                        Timing(connected, up, down)
                    } finally {
                        if (openSocket.compareAndSet(socket, null)) runCatching { socket.close() }
                    }
                }
                if (result.isActive) result.resumeWith(timing)
            }
        }
    }

    private fun exchange(socket: BluetoothSocket, simultaneous: Boolean): Pair<Long, Long> {
        val output = socket.outputStream
        val input = DataInputStream(socket.inputStream)
        val times = if (simultaneous) exchangeSimultaneously(socket, output, input)
            else sendVolume(output) to receiveVolume(input)
        output.write("PASS".encodeToByteArray())
        output.flush()
        val done = ByteArray(4)
        input.readFully(done)
        check(done.contentEquals("DONE".encodeToByteArray()))
        return times
    }

    private fun exchangeSimultaneously(
        socket: BluetoothSocket, output: OutputStream, input: DataInputStream,
    ): Pair<Long, Long> {
        val read = FutureTask {
            try {
                receiveVolume(input)
            } catch (failure: Exception) {
                runCatching { socket.close() }
                throw failure
            }
        }
        thread(isDaemon = true, name = "rfcomm-benchmark-read") { read.run() }
        return try {
            sendVolume(output) to read.get()
        } catch (failure: Exception) {
            runCatching { socket.close() }
            throw failure
        }
    }

    private fun sendVolume(output: OutputStream): Long {
        val buffer = ByteArray(SmokeProtocol.BUFFER_SIZE)
        val start = SystemClock.elapsedRealtimeNanos()
        for (offset in 0 until SmokeProtocol.SIZE step buffer.size) {
            val count = minOf(buffer.size, SmokeProtocol.SIZE - offset)
            for (index in 0 until count) {
                buffer[index] = SmokeProtocol.pattern(index + offset, SmokeProtocol.UP_MULTIPLIER, SmokeProtocol.UP_OFFSET)
            }
            output.write(buffer, 0, count)
        }
        output.flush()
        return SystemClock.elapsedRealtimeNanos() - start
    }

    private fun receiveVolume(input: DataInputStream): Long {
        val buffer = ByteArray(SmokeProtocol.BUFFER_SIZE)
        val start = SystemClock.elapsedRealtimeNanos()
        for (offset in 0 until SmokeProtocol.SIZE step buffer.size) {
            val count = minOf(buffer.size, SmokeProtocol.SIZE - offset)
            input.readFully(buffer, 0, count)
            for (index in 0 until count) {
                check(buffer[index] == SmokeProtocol.pattern(index + offset, SmokeProtocol.DOWN_MULTIPLIER, SmokeProtocol.DOWN_OFFSET))
            }
        }
        return SystemClock.elapsedRealtimeNanos() - start
    }
}
