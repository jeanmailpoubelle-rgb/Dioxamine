package io.github.rhythmcache.dioxamine.adb.discovery

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.github.rhythmcache.dioxamine.adb.SavedAdbAddresses
import io.github.rhythmcache.dioxamine.adb.parseIpAndPort
import io.github.rhythmcache.dioxamine.core.AppLogger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/**
 * Discovers ADB devices across Layer 3 VPN tunnels (such as WireGuard) where
 * multicast mDNS ([android.net.nsd.NsdManager]) does not traverse the tunnel.
 *
 * Combines three complementary unicast strategies:
 * 1. Immediate TCP probe of previously saved `ip:port` addresses.
 * 2. RFC 6762 §6.7 unicast mDNS / DNS-SD queries (UDP 5353 & DNS 53) to discover
 *    Wireless Debugging (TLS) dynamic ports and `_adb._tcp` services.
 * 3. Bounded-concurrency TCP port 5555 scan across auto-detected VPN / home LAN
 *    subnets and user-configured custom subnets.
 */
class VpnAdbScanner(private val context: Context) {

    val discovered = mutableStateMapOf<String, DiscoveredAdbDevice>()

    var isVpnActive by mutableStateOf(false)
        private set

    var vpnInterfaceName by mutableStateOf<String?>(null)
        private set

    var isScanning by mutableStateOf(false)
        private set

    var autoDetectedSubnets by mutableStateOf<List<CidrSubnet>>(emptyList())
        private set

    var customSubnets by mutableStateOf<List<CidrSubnet>>(emptyList())
        private set

    var activeSubnets by mutableStateOf<List<CidrSubnet>>(emptyList())
        private set

    var scannedHosts by mutableIntStateOf(0)
        private set

    var totalHosts by mutableIntStateOf(0)
        private set

    var portScanHost by mutableStateOf<String?>(null)
        private set

    var scannedPorts by mutableIntStateOf(0)
        private set

    var totalPorts by mutableIntStateOf(0)
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var scanJob: Job? = null

    fun start() {
        refreshAndScan(forceScanEvenWithoutVpn = false)
    }

    fun rescan() {
        refreshAndScan(forceScanEvenWithoutVpn = true)
    }

    fun addCustomSubnet(input: String): CidrSubnet? {
        val added = SavedVpnSubnets.add(context, input) ?: return null
        customSubnets = SavedVpnSubnets.getAll(context)
        refreshAndScan(forceScanEvenWithoutVpn = true)
        return added
    }

    fun removeCustomSubnet(cidr: String) {
        SavedVpnSubnets.remove(context, cidr)
        customSubnets = SavedVpnSubnets.getAll(context)
        refreshAndScan(forceScanEvenWithoutVpn = false)
    }

    fun stop() {
        scanJob?.cancel()
        scanJob = null
        isScanning = false
        portScanHost = null
    }

    fun dispose() {
        stop()
        scope.cancel()
    }

    private fun refreshAndScan(forceScanEvenWithoutVpn: Boolean) {
        scanJob?.cancel()
        scanJob = scope.launch {
            val vpnInfo = VpnSubnetDetector.detect(context)
            val savedCustom = SavedVpnSubnets.getAll(context)

            // Merge custom subnets first, then auto-detected VPN subnets (deduplicated)
            val mergedSubnets = LinkedHashSet<CidrSubnet>().apply {
                addAll(savedCustom)
                addAll(vpnInfo.autoDetectedSubnets)
            }.toList()

            val shouldScan = vpnInfo.isVpnActive || savedCustom.isNotEmpty() || forceScanEvenWithoutVpn

            withContext(Dispatchers.Main) {
                isVpnActive = vpnInfo.isVpnActive
                vpnInterfaceName = vpnInfo.vpnInterfaceName
                autoDetectedSubnets = vpnInfo.autoDetectedSubnets
                customSubnets = savedCustom
                activeSubnets = mergedSubnets
                discovered.clear()
                scannedHosts = 0
                totalHosts = 0
                portScanHost = null
                scannedPorts = 0
                totalPorts = 0
                isScanning = shouldScan && (mergedSubnets.isNotEmpty() || vpnInfo.isVpnActive)
            }

            if (!shouldScan) return@launch

            try {
                val localIps = VpnSubnetDetector.getAllLocalIpv4Addresses() + vpnInfo.localVpnIps
                val targetIps = LinkedHashSet<String>()
                for (subnet in mergedSubnets) {
                    for (ip in subnet.hostIps()) {
                        if (ip !in localIps) {
                            targetIps.add(ip)
                        }
                    }
                }

                // Single-host (/32) targets get full Wireless Debugging TLS ephemeral port scanning
                val singleHostTargets = mergedSubnets
                    .filter { it.prefixLength == 32 }
                    .flatMap { it.hostIps() }
                    .filter { it !in localIps }
                    .distinct()

                val ipList = targetIps.toList()
                withContext(Dispatchers.Main) {
                    totalHosts = ipList.size
                }

                AppLogger.i(
                    TAG,
                    "Starting VPN/subnet scan: vpnActive=${vpnInfo.isVpnActive}, " +
                        "subnets=${mergedSubnets.map { it.cidr }}, hosts=${ipList.size}, " +
                        "singleHostTlsTargets=$singleHostTargets"
                )

                coroutineScope {
                    // 1. Fast-path: probe previously saved ip:port endpoints immediately
                    val savedJob = launch {
                        probeSavedAddresses(localIps)
                    }

                    // 2. Unicast mDNS / DNS-SD probe for TLS & TCP services
                    val mdnsJob = launch {
                        if (ipList.isNotEmpty() || vpnInfo.dnsServers.isNotEmpty()) {
                            UnicastMdnsProber.probe(
                                targetIps = ipList,
                                dnsServers = vpnInfo.dnsServers,
                                listenWindowMs = 1800L
                            ) { device ->
                                emitDiscovered(device, isFromMdns = true)
                            }
                        }
                    }

                    // 3. Concurrent TCP port 5555 scan across target subnet hosts
                    val tcpJob = launch {
                        if (ipList.isNotEmpty()) {
                            scanTcpAdbPort(ipList)
                        }
                    }

                    // 4. For single-IP (/32) targets, scan Android Wireless Debugging ephemeral TLS ports
                    val tlsPortScanJob = launch {
                        for (hostIp in singleHostTargets) {
                            withContext(Dispatchers.Main) {
                                portScanHost = hostIp
                                scannedPorts = 0
                                totalPorts = HostAdbPortScanner.DEFAULT_TLS_PORT_RANGE.last -
                                    HostAdbPortScanner.DEFAULT_TLS_PORT_RANGE.first + 1
                            }
                            HostAdbPortScanner.scanHostPorts(
                                host = hostIp,
                                onProgress = { scanned, total ->
                                    scope.launch(Dispatchers.Main) {
                                        scannedPorts = scanned
                                        totalPorts = total
                                    }
                                },
                                onFound = { port, serviceType ->
                                    val friendlyName = resolveFriendlyName(hostIp)
                                    val displayName = when (serviceType) {
                                        AdbServiceType.TLS_CONNECT -> friendlyName ?: "ADB Wireless ($hostIp)"
                                        AdbServiceType.TLS_PAIRING -> friendlyName ?: "ADB Pairing ($hostIp)"
                                        AdbServiceType.TCP -> friendlyName ?: "ADB Device ($hostIp)"
                                    }
                                    emitDiscovered(
                                        DiscoveredAdbDevice(
                                            serviceName = displayName,
                                            host = hostIp,
                                            port = port,
                                            type = serviceType,
                                            deviceId = hostIp
                                        ),
                                        isFromMdns = false
                                    )
                                }
                            )
                        }
                        withContext(Dispatchers.Main) {
                            portScanHost = null
                        }
                    }

                    savedJob.join()
                    mdnsJob.join()
                    tcpJob.join()
                    tlsPortScanJob.join()
                }
            } catch (_: CancellationException) {
                // Normal cancellation on stop/rescan
            } catch (e: Exception) {
                AppLogger.w(TAG, "VPN scan error: ${e.message}")
            } finally {
                withContext(Dispatchers.Main) {
                    isScanning = false
                    portScanHost = null
                }
            }
        }
    }

    private suspend fun probeSavedAddresses(localIps: Set<String>) = coroutineScope {
        val saved = SavedAdbAddresses.getAll(context)
        if (saved.isEmpty()) return@coroutineScope

        val semaphore = Semaphore(16)
        saved.map { entry ->
            async(Dispatchers.IO) {
                val (ip, portStr) = parseIpAndPort(entry)
                val port = portStr?.toIntOrNull() ?: DEFAULT_ADB_TCP_PORT
                if (ip.isBlank() || ip.equals("localhost", ignoreCase = true) || ip in localIps) {
                    return@async
                }
                if (port !in 1..65535) return@async

                semaphore.withPermit {
                    if (isTcpPortOpen(ip, port, SAVED_PROBE_TIMEOUT_MS)) {
                        val displayName = resolveFriendlyName(ip) ?: "ADB Device ($ip)"
                        val device = DiscoveredAdbDevice(
                            serviceName = displayName,
                            host = ip,
                            port = port,
                            type = AdbServiceType.TCP,
                            deviceId = ip
                        )
                        emitDiscovered(device, isFromMdns = false)
                    }
                }
            }
        }.awaitAll()
    }

    private suspend fun scanTcpAdbPort(targetIps: List<String>) = coroutineScope {
        val semaphore = Semaphore(MAX_CONCURRENT_TCP_PROBES)
        val completed = AtomicInteger(0)

        targetIps.map { ip ->
            async(Dispatchers.IO) {
                semaphore.withPermit {
                    val open = isTcpPortOpen(ip, DEFAULT_ADB_TCP_PORT, TCP_SCAN_TIMEOUT_MS)
                    val done = completed.incrementAndGet()
                    if (done % 16 == 0 || done == targetIps.size) {
                        withContext(Dispatchers.Main) {
                            scannedHosts = done
                        }
                    }
                    if (open) {
                        val displayName = resolveFriendlyName(ip) ?: "ADB Device ($ip)"
                        val device = DiscoveredAdbDevice(
                            serviceName = displayName,
                            host = ip,
                            port = DEFAULT_ADB_TCP_PORT,
                            type = AdbServiceType.TCP,
                            deviceId = ip
                        )
                        AppLogger.i(TAG, "TCP scan found ADB device at $ip:$DEFAULT_ADB_TCP_PORT ($displayName)")
                        emitDiscovered(device, isFromMdns = false)
                    }
                }
            }
        }.awaitAll()
    }

    private fun emitDiscovered(device: DiscoveredAdbDevice, isFromMdns: Boolean) {
        scope.launch(Dispatchers.Main) {
            val endpointKey = "${device.host}:${device.port}|${device.type.serviceType}"
            val existing = discovered[endpointKey]
            // Prefer richer mDNS metadata over generic TCP probe names
            if (existing == null || isFromMdns) {
                discovered[endpointKey] = device
            }
        }
    }

    private fun isTcpPortOpen(host: String, port: Int, timeoutMs: Int): Boolean {
        return runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), timeoutMs)
                true
            }
        }.getOrDefault(false)
    }

    private fun resolveFriendlyName(ip: String): String? {
        return runCatching {
            val addr = InetAddress.getByName(ip)
            val hostName = addr.hostName?.trim()
            if (!hostName.isNullOrBlank() && hostName != ip) {
                hostName.removeSuffix(".local").removeSuffix(".lan")
            } else {
                null
            }
        }.getOrNull()
    }

    companion object {
        private const val TAG = "VpnAdbScanner"
        private const val DEFAULT_ADB_TCP_PORT = 5555
        private const val TCP_SCAN_TIMEOUT_MS = 450
        private const val SAVED_PROBE_TIMEOUT_MS = 700
        private const val MAX_CONCURRENT_TCP_PROBES = 64
    }
}
