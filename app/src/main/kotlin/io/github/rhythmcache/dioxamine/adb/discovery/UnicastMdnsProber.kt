package io.github.rhythmcache.dioxamine.adb.discovery

import io.github.rhythmcache.dioxamine.core.AppLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Lightweight RFC 6762 / RFC 1035 unicast mDNS & DNS-SD prober.
 *
 * Multicast mDNS (`224.0.0.251:5353`) does not cross Layer 3 VPN tunnels such as WireGuard.
 * By sending legacy unicast DNS-SD PTR queries (from an ephemeral source port != 5353) directly
 * to target hosts on UDP port 5353 (and optional DNS-SD servers on port 53), RFC 6762 §6.7
 * compliant responders (Avahi reflectors, routers, and devices that answer unicast mDNS)
 * reply unicast back through the VPN tunnel with full PTR/SRV/A records, including the
 * dynamic ports used by Android 11+ Wireless Debugging (TLS).
 */
object UnicastMdnsProber {
    private const val TAG = "UnicastMdnsProber"
    private const val MDNS_PORT = 5353
    private const val DNS_PORT = 53

    private const val TYPE_A = 1
    private const val TYPE_PTR = 12
    private const val TYPE_AAAA = 28
    private const val TYPE_SRV = 33
    private const val CLASS_IN = 1

    private val SERVICE_DOMAINS: List<Pair<String, AdbServiceType>> = listOf(
        "_adb-tls-connect._tcp.local" to AdbServiceType.TLS_CONNECT,
        "_adb-tls-pairing._tcp.local" to AdbServiceType.TLS_PAIRING,
        "_adb._tcp.local" to AdbServiceType.TCP
    )

    internal data class DnsRecord(
        val name: String,
        val type: Int,
        val rdata: ByteArray,
        val rdataOffset: Int
    )

    internal data class ParsedMdnsResponse(
        val ptrTargets: List<Pair<String, String>>, // (serviceDomain, instanceFullName)
        val srvRecords: Map<String, Pair<String, Int>>, // instanceFullName (lowercase) -> (targetHost, port)
        val aRecords: Map<String, List<String>> // hostname (lowercase) -> list of IPv4 strings
    )

    /**
     * Probes [targetIps] over UDP 5353 (and [dnsServers] over UDP 5353 and 53) for ADB DNS-SD
     * services, invoking [onDiscovered] as each service is resolved.
     */
    suspend fun probe(
        targetIps: List<String>,
        dnsServers: List<String> = emptyList(),
        listenWindowMs: Long = 1600L,
        onDiscovered: (DiscoveredAdbDevice) -> Unit
    ) = withContext(Dispatchers.IO) {
        if (targetIps.isEmpty() && dnsServers.isEmpty()) return@withContext

        val ptrQueries = SERVICE_DOMAINS.mapIndexed { idx, (domain, _) ->
            domain to buildDnsQuery(transactionId = 0x4100 + idx, qname = domain, qtype = TYPE_PTR)
        }

        val socket = runCatching { DatagramSocket(0) }.getOrNull() ?: return@withContext
        try {
            socket.soTimeout = 200

            // Send PTR queries to DNS servers first (e.g., home router running Avahi/mDNS reflector)
            for (dnsIp in dnsServers) {
                if (!isActive) return@withContext
                val addr = runCatching { InetAddress.getByName(dnsIp) }.getOrNull() ?: continue
                for ((_, query) in ptrQueries) {
                    runCatching { socket.send(DatagramPacket(query, query.size, addr, MDNS_PORT)) }
                    runCatching { socket.send(DatagramPacket(query, query.size, addr, DNS_PORT)) }
                }
            }

            // Send unicast mDNS PTR queries to each target host on UDP 5353
            for (ip in targetIps) {
                if (!isActive) return@withContext
                val addr = runCatching { InetAddress.getByName(ip) }.getOrNull() ?: continue
                for ((_, query) in ptrQueries) {
                    runCatching { socket.send(DatagramPacket(query, query.size, addr, MDNS_PORT)) }
                }
            }

            val pendingPtrInstances = HashMap<String, Pair<AdbServiceType, InetAddress>>()
            val seenKeys = HashSet<String>()
            val recvBuf = ByteArray(4096)
            val deadline = System.currentTimeMillis() + listenWindowMs

            while (isActive && System.currentTimeMillis() < deadline) {
                val packet = DatagramPacket(recvBuf, recvBuf.size)
                val received = try {
                    socket.receive(packet)
                    true
                } catch (_: SocketTimeoutException) {
                    false
                } catch (_: Exception) {
                    break
                }

                if (!received || packet.length < 12) continue

                val senderIp = packet.address.hostAddress?.removePrefix("/") ?: continue
                val data = packet.data.copyOf(packet.length)
                val parsed = parseDnsResponse(data) ?: continue

                // Record any newly seen PTR instances and emit or send follow-up SRV query
                for ((ptrOwner, instanceFullName) in parsed.ptrTargets) {
                    val serviceType = matchServiceType(ptrOwner) ?: continue
                    val srv = parsed.srvRecords[instanceFullName.lowercase()]
                    if (srv != null) {
                        val (targetHost, port) = srv
                        val hostIp = resolveHostIp(targetHost, parsed.aRecords, senderIp)
                        emitDevice(instanceFullName, hostIp, port, serviceType, seenKeys, onDiscovered)
                    } else {
                        val key = instanceFullName.lowercase()
                        if (key !in pendingPtrInstances) {
                            pendingPtrInstances[key] = serviceType to packet.address
                            // Send follow-up SRV query to the responder
                            val srvQuery = buildDnsQuery(
                                transactionId = (0x4200 + pendingPtrInstances.size) and 0xFFFF,
                                qname = instanceFullName,
                                qtype = TYPE_SRV
                            )
                            runCatching {
                                socket.send(DatagramPacket(srvQuery, srvQuery.size, packet.address, packet.port))
                            }
                        }
                    }
                }

                // Resolve any pending PTR instances whose SRV arrived in a follow-up packet
                for ((instanceLower, srv) in parsed.srvRecords) {
                    val pending = pendingPtrInstances[instanceLower]
                    val serviceType = pending?.first ?: matchServiceTypeFromInstance(instanceLower) ?: continue
                    val (targetHost, port) = srv
                    val hostIp = resolveHostIp(targetHost, parsed.aRecords, senderIp)
                    emitDevice(instanceLower, hostIp, port, serviceType, seenKeys, onDiscovered)
                }
            }
        } catch (e: Exception) {
            AppLogger.w(TAG, "Unicast mDNS probe error: ${e.message}")
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun emitDevice(
        instanceFullName: String,
        hostIp: String,
        port: Int,
        serviceType: AdbServiceType,
        seenKeys: MutableSet<String>,
        onDiscovered: (DiscoveredAdbDevice) -> Unit
    ) {
        if (port !in 1..65535 || hostIp.isBlank()) return
        val instanceName = extractInstanceName(instanceFullName)
        val dedupeKey = "$hostIp:$port|${serviceType.serviceType}"
        if (!seenKeys.add(dedupeKey)) return

        val device = DiscoveredAdbDevice(
            serviceName = instanceName,
            host = hostIp,
            port = port,
            type = serviceType,
            deviceId = extractDeviceIdentity(instanceName)
        )
        AppLogger.i(TAG, "Unicast mDNS discovered ${device.serviceName} -> $hostIp:$port (${serviceType.serviceType})")
        onDiscovered(device)
    }

    private fun resolveHostIp(
        targetHost: String,
        aRecords: Map<String, List<String>>,
        fallbackSenderIp: String
    ): String {
        val candidates = aRecords[targetHost.lowercase()].orEmpty()
        val usable = candidates.firstOrNull { ip ->
            ip != "127.0.0.1" && ip != "0.0.0.0" && !ip.startsWith("169.254.")
        }
        return usable ?: fallbackSenderIp
    }

    internal fun extractInstanceName(fullName: String): String {
        val lower = fullName.lowercase().trimEnd('.')
        for ((domain, _) in SERVICE_DOMAINS) {
            val suffix = ".$domain"
            if (lower.endsWith(suffix) && fullName.length > suffix.length) {
                return fullName.trimEnd('.').dropLast(suffix.length)
            }
        }
        return fullName.substringBefore('.').ifBlank { fullName }
    }

    private fun matchServiceType(domain: String): AdbServiceType? {
        val normalized = domain.lowercase().trimEnd('.')
        return SERVICE_DOMAINS.firstOrNull { (svcDomain, _) ->
            normalized == svcDomain || normalized.startsWith(svcDomain.removeSuffix(".local"))
        }?.second
    }

    private fun matchServiceTypeFromInstance(instanceLower: String): AdbServiceType? {
        val normalized = instanceLower.trimEnd('.')
        return SERVICE_DOMAINS.firstOrNull { (svcDomain, _) ->
            normalized.endsWith(".$svcDomain") || normalized.contains(svcDomain.removeSuffix(".local"))
        }?.second
    }

    /**
     * Builds a standard RFC 1035 / RFC 6762 §6.7 unicast DNS query packet.
     */
    internal fun buildDnsQuery(transactionId: Int, qname: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream(64)
        // Header: ID, Flags (0x0000 = standard query), QDCOUNT=1, AN=0, NS=0, AR=0
        out.write((transactionId ushr 8) and 0xFF)
        out.write(transactionId and 0xFF)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x01) // QDCOUNT = 1
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)
        out.write(0x00)

        // QNAME
        for (label in qname.trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            if (bytes.isEmpty() || bytes.size > 63) continue
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)

        // QTYPE
        out.write((qtype ushr 8) and 0xFF)
        out.write(qtype and 0xFF)
        // QCLASS = IN (0x0001)
        out.write((CLASS_IN ushr 8) and 0xFF)
        out.write(CLASS_IN and 0xFF)

        return out.toByteArray()
    }

    /**
     * Parses a DNS/mDNS response packet and extracts PTR, SRV, and A records.
     */
    internal fun parseDnsResponse(data: ByteArray): ParsedMdnsResponse? {
        if (data.size < 12) return null
        val flags = readU16(data, 2)
        // Must be a response (QR bit = 1) with no error (RCODE = 0)
        if ((flags and 0x8000) == 0) return null
        if ((flags and 0x000F) != 0) return null

        val qdCount = readU16(data, 4)
        val anCount = readU16(data, 6)
        val nsCount = readU16(data, 8)
        val arCount = readU16(data, 10)

        var offset = 12
        // Skip questions
        repeat(qdCount) {
            val (_, nextOffset) = readDnsName(data, offset) ?: return null
            offset = nextOffset + 4 // QTYPE + QCLASS
            if (offset > data.size) return null
        }

        val totalRRs = anCount + nsCount + arCount
        val ptrTargets = ArrayList<Pair<String, String>>()
        val srvRecords = HashMap<String, Pair<String, Int>>()
        val aRecords = HashMap<String, MutableList<String>>()

        repeat(totalRRs) {
            if (offset >= data.size) return@repeat
            val (name, afterName) = readDnsName(data, offset) ?: return@repeat
            if (afterName + 10 > data.size) return@repeat
            val type = readU16(data, afterName)
            // skip class (2) and TTL (4)
            val rdLength = readU16(data, afterName + 8)
            val rdataOffset = afterName + 10
            if (rdataOffset + rdLength > data.size) return@repeat

            when (type) {
                TYPE_PTR -> {
                    val (target, _) = readDnsName(data, rdataOffset) ?: return@repeat
                    if (target.isNotBlank()) {
                        ptrTargets.add(name to target)
                    }
                }
                TYPE_SRV -> {
                    if (rdLength >= 6) {
                        val port = readU16(data, rdataOffset + 4)
                        val (target, _) = readDnsName(data, rdataOffset + 6) ?: return@repeat
                        if (target.isNotBlank() && port in 1..65535) {
                            srvRecords[name.lowercase()] = target to port
                        }
                    }
                }
                TYPE_A -> {
                    if (rdLength == 4) {
                        val ip = "${data[rdataOffset].toInt() and 0xFF}." +
                            "${data[rdataOffset + 1].toInt() and 0xFF}." +
                            "${data[rdataOffset + 2].toInt() and 0xFF}." +
                            "${data[rdataOffset + 3].toInt() and 0xFF}"
                        aRecords.getOrPut(name.lowercase()) { mutableListOf() }.add(ip)
                    }
                }
                TYPE_AAAA -> {
                    // Ignored for IPv4 VPN discovery
                }
            }

            offset = rdataOffset + rdLength
        }

        return ParsedMdnsResponse(ptrTargets, srvRecords, aRecords)
    }

    private fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    /**
     * Reads a DNS domain name starting at [startOffset], following RFC 1035 compression pointers.
     * Returns `(domainName, nextOffsetAfterNameField)` or `null` if malformed.
     */
    internal fun readDnsName(data: ByteArray, startOffset: Int): Pair<String, Int>? {
        val labels = ArrayList<String>()
        var offset = startOffset
        var endOffset = -1
        var jumps = 0

        while (offset < data.size) {
            val len = data[offset].toInt() and 0xFF
            if (len == 0) {
                if (endOffset == -1) endOffset = offset + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (offset + 1 >= data.size) return null
                val ptr = ((len and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                if (ptr >= data.size) return null
                if (endOffset == -1) endOffset = offset + 2
                offset = ptr
                jumps++
                if (jumps > 16) return null // Prevent compression pointer loops
                continue
            }
            if ((len and 0xC0) != 0) return null
            offset++
            if (offset + len > data.size) return null
            labels.add(String(data, offset, len, Charsets.UTF_8))
            offset += len
        }

        if (endOffset == -1) return null
        return labels.joinToString(".") to endOffset
    }
}
