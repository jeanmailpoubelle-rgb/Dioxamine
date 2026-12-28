package io.github.rhythmcache.dioxamine.adb.discovery

import io.github.rhythmcache.dioxamine.core.AppLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel

/**
 * Fast non-blocking NIO [Selector] port scanner + ADB protocol verifier for discovering
 * Android 11+ Wireless Debugging (random TLS port) on a known single IP over WireGuard/VPN.
 *
 * Android's `adbd` binds Wireless Debugging to an ephemeral port from Linux's
 * `net.ipv4.ip_local_port_range` (typically 32768..60999, occasionally 30000..49999).
 *
 * Over a routed WireGuard VPN, closed ports on a live LAN host immediately reply with TCP RST
 * (~1 RTT), so a single NIO [Selector] keeping ~200 non-blocking [SocketChannel]s in flight
 * can scan the entire ephemeral port range in a few seconds with minimal memory and zero
 * thread-pool exhaustion. Any open port is verified by sending a plaintext ADB `A_CNXN` header
 * and checking whether the device replies with `A_STLS` (Wireless Debugging TLS) or
 * `A_CNXN`/`A_AUTH` (plain TCP ADB), eliminating false positives.
 */
object HostAdbPortScanner {
    private const val TAG = "HostAdbPortScanner"

    private const val ADB_CMD_CNXN = 0x4e584e43 // "CNXN"
    private const val ADB_CMD_AUTH = 0x48545541 // "AUTH"
    private const val ADB_CMD_STLS = 0x534c5453 // "STLS"
    private const val ADB_VERSION = 0x01000001
    private const val ADB_MAX_PAYLOAD = 0x00100000

    private const val MAX_IN_FLIGHT = 200
    private const val CONNECT_TIMEOUT_MS = 450L
    private const val VERIFY_TIMEOUT_MS = 700

    /**
     * Default Android Wireless Debugging ephemeral port range (Linux `ip_local_port_range`).
     * Most devices pick ports in 32768..49999, followed by 50000..60999.
     */
    val DEFAULT_TLS_PORT_RANGE: IntRange = 32768..60999

    private class PendingProbe(
        val channel: SocketChannel,
        val port: Int,
        val startedAtMs: Long
    )

    /**
     * Scans [portRange] on [host] using a single non-blocking NIO [Selector].
     *
     * Invokes [onProgress] periodically with `(scannedPorts, totalPorts)` and [onFound] whenever
     * an ADB TLS or TCP port is confirmed. Stops early if [stopOnFirstTls] is true and a
     * Wireless Debugging TLS port is found.
     */
    suspend fun scanHostPorts(
        host: String,
        portRange: IntRange = DEFAULT_TLS_PORT_RANGE,
        maxInFlight: Int = MAX_IN_FLIGHT,
        connectTimeoutMs: Long = CONNECT_TIMEOUT_MS,
        stopOnFirstTls: Boolean = true,
        onProgress: (scanned: Int, total: Int) -> Unit = { _, _ -> },
        onFound: (port: Int, type: AdbServiceType) -> Unit
    ) = withContext(Dispatchers.IO) {
        val totalPorts = (portRange.last - portRange.first + 1).coerceAtLeast(0)
        if (totalPorts == 0) return@withContext

        logInfo("Starting NIO port scan on $host for ports ${portRange.first}..${portRange.last} ($totalPorts ports)")
        val startMs = System.currentTimeMillis()

        val selector = Selector.open()
        val inFlight = LinkedHashMap<SocketChannel, PendingProbe>(maxInFlight * 2)
        var nextPort = portRange.first
        var scannedCount = 0
        var lastReportedCount = 0
        var foundTls = false

        try {
            while (isActive && !foundTls && (nextPort <= portRange.last || inFlight.isNotEmpty())) {
                // Fill pipeline up to maxInFlight concurrent non-blocking connect attempts
                while (isActive && !foundTls && nextPort <= portRange.last && inFlight.size < maxInFlight) {
                    val port = nextPort++
                    val ch = runCatching {
                        SocketChannel.open().apply {
                            configureBlocking(false)
                            connect(InetSocketAddress(host, port))
                        }
                    }.getOrNull()

                    if (ch == null) {
                        scannedCount++
                        continue
                    }

                    if (ch.isConnected) {
                        runCatching { ch.close() }
                        scannedCount++
                        val verified = verifyAdbPort(host, port)
                        if (verified != null) {
                            onFound(port, verified)
                            if (stopOnFirstTls && verified == AdbServiceType.TLS_CONNECT) {
                                foundTls = true
                                break
                            }
                        }
                    } else {
                        runCatching {
                            ch.register(selector, SelectionKey.OP_CONNECT)
                            inFlight[ch] = PendingProbe(ch, port, System.currentTimeMillis())
                        }.onFailure {
                            runCatching { ch.close() }
                            scannedCount++
                        }
                    }
                }

                if (foundTls || inFlight.isEmpty()) break

                selector.select(40L)
                val now = System.currentTimeMillis()
                val readyKeys = selector.selectedKeys().iterator()
                while (readyKeys.hasNext()) {
                    val key = readyKeys.next()
                    readyKeys.remove()
                    val ch = key.channel() as? SocketChannel ?: continue
                    val probe = inFlight.remove(ch) ?: continue

                    val connected = runCatching {
                        key.isValid && key.isConnectable && ch.finishConnect()
                    }.getOrDefault(false)

                    runCatching { key.cancel() }
                    runCatching { ch.close() }
                    scannedCount++

                    if (connected && isActive) {
                        val verified = verifyAdbPort(host, probe.port)
                        if (verified != null) {
                            logInfo("Confirmed $verified on $host:${probe.port} in ${System.currentTimeMillis() - startMs}ms")
                            onFound(probe.port, verified)
                            if (stopOnFirstTls && verified == AdbServiceType.TLS_CONNECT) {
                                foundTls = true
                                break
                            }
                        }
                    }
                }

                // Evict timed-out probes so filtered/dropped ports never stall the pipeline
                if (!foundTls && inFlight.isNotEmpty()) {
                    val iter = inFlight.entries.iterator()
                    while (iter.hasNext()) {
                        val (ch, probe) = iter.next()
                        if (now - probe.startedAtMs >= connectTimeoutMs) {
                            iter.remove()
                            runCatching { ch.keyFor(selector)?.cancel() }
                            runCatching { ch.close() }
                            scannedCount++
                        }
                    }
                }

                if (scannedCount - lastReportedCount >= 256 || scannedCount >= totalPorts) {
                    lastReportedCount = scannedCount
                    onProgress(scannedCount.coerceAtMost(totalPorts), totalPorts)
                }
            }
        } finally {
            for (ch in inFlight.keys) {
                runCatching { ch.close() }
            }
            inFlight.clear()
            runCatching { selector.close() }
            onProgress(scannedCount.coerceAtMost(totalPorts), totalPorts)
            logInfo("Finished port scan on $host: scanned $scannedCount/$totalPorts in ${System.currentTimeMillis() - startMs}ms (foundTls=$foundTls)")
        }
    }

    private fun logInfo(message: String) {
        runCatching { AppLogger.i(TAG, message) }
    }

    /**
     * Connects to [host]:[port], sends a plaintext ADB `A_CNXN` probe packet, and classifies
     * the 24-byte ADB response header:
     * - `A_STLS` -> [AdbServiceType.TLS_CONNECT] (Android 11+ Wireless Debugging)
     * - `A_CNXN` or `A_AUTH` -> [AdbServiceType.TCP] (plain ADB over TCP)
     * - Anything else / timeout -> `null`
     */
    internal fun verifyAdbPort(
        host: String,
        port: Int,
        timeoutMs: Int = VERIFY_TIMEOUT_MS
    ): AdbServiceType? {
        return runCatching {
            Socket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                val out = socket.getOutputStream()
                val input = socket.getInputStream()

                out.write(buildAdbCnxnProbe())
                out.flush()

                val header = ByteArray(24)
                var read = 0
                while (read < 24) {
                    val r = input.read(header, read, 24 - read)
                    if (r == -1) return@runCatching null
                    read += r
                }
                classifyAdbResponseHeader(header)
            }
        }.getOrNull()
    }

    internal fun buildAdbCnxnProbe(): ByteArray {
        val payload = "host::\u0000".toByteArray(Charsets.US_ASCII)
        var crc = 0
        for (b in payload) {
            crc += (b.toInt() and 0xFF)
        }
        val buf = ByteBuffer.allocate(24 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(ADB_CMD_CNXN)
        buf.putInt(ADB_VERSION)
        buf.putInt(ADB_MAX_PAYLOAD)
        buf.putInt(payload.size)
        buf.putInt(crc)
        buf.putInt(ADB_CMD_CNXN xor -1)
        buf.put(payload)
        return buf.array()
    }

    internal fun classifyAdbResponseHeader(header: ByteArray): AdbServiceType? {
        if (header.size < 24) return null
        val buf = ByteBuffer.wrap(header, 0, 24).order(ByteOrder.LITTLE_ENDIAN)
        val cmd = buf.int
        buf.int // arg0
        buf.int // arg1
        buf.int // dataLen
        buf.int // crc
        val magic = buf.int
        if (magic != (cmd xor -1)) return null

        return when (cmd) {
            ADB_CMD_STLS -> AdbServiceType.TLS_CONNECT
            ADB_CMD_CNXN, ADB_CMD_AUTH -> AdbServiceType.TCP
            else -> null
        }
    }
}
