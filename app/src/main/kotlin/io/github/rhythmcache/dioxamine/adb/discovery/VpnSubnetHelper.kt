package io.github.rhythmcache.dioxamine.adb.discovery

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import io.github.rhythmcache.dioxamine.adb.SavedAdbAddresses
import io.github.rhythmcache.dioxamine.core.AppLogger
import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * Represents a scannable IPv4 CIDR subnet (prefix length 23..32, max 512 hosts).
 */
data class CidrSubnet(
    val networkAddress: Int,
    val prefixLength: Int
) {
    val cidr: String
        get() = "${intToIpv4(networkAddress)}/$prefixLength"

    val hostCount: Int
        get() = when (prefixLength) {
            32 -> 1
            31 -> 2
            else -> ((1L shl (32 - prefixLength)) - 2L).toInt().coerceAtLeast(0)
        }

    /**
     * Expands this subnet into all scannable host IPv4 addresses.
     */
    fun hostIps(): List<String> {
        if (prefixLength !in MIN_SCANNABLE_PREFIX..32) return emptyList()
        if (prefixLength == 32) return listOf(intToIpv4(networkAddress))
        if (prefixLength == 31) {
            return listOf(intToIpv4(networkAddress), intToIpv4(networkAddress or 1))
        }
        val size = 1 shl (32 - prefixLength)
        val result = ArrayList<String>((size - 2).coerceAtLeast(0))
        // Skip network address (offset 0) and broadcast address (offset size - 1)
        for (offset in 1 until size - 1) {
            result.add(intToIpv4(networkAddress or offset))
        }
        return result
    }

    companion object {
        const val MIN_SCANNABLE_PREFIX = 23

        /**
         * Parses a user-supplied CIDR or IP string into a normalized [CidrSubnet].
         *
         * Accepted formats:
         * - Full CIDR: `"192.168.1.0/24"`, `"10.8.0.5/24"` (normalized to network address)
         * - Single IPv4: `"192.168.1.42"` -> `"192.168.1.42/32"`
         * - 3-octet prefix: `"192.168.1"` or `"192.168.1."` -> `"192.168.1.0/24"`
         *
         * Returns `null` if invalid or if the prefix length is outside [MIN_SCANNABLE_PREFIX]..32.
         */
        fun parse(raw: String): CidrSubnet? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null

            // Convenience: 3-octet prefix like "192.168.1" or "192.168.1."
            val withoutTrailingDot = trimmed.removeSuffix(".")
            if (!withoutTrailingDot.contains("/")) {
                val dotParts = withoutTrailingDot.split(".")
                if (dotParts.size == 3 && dotParts.all { it.toIntOrNull() in 0..255 }) {
                    val ipInt = ipv4ToInt("$withoutTrailingDot.0") ?: return null
                    return fromIpAndPrefix(ipInt, 24)
                }
            }

            val slashIdx = trimmed.indexOf('/')
            val ipPart: String
            val prefix: Int
            if (slashIdx >= 0) {
                ipPart = trimmed.substring(0, slashIdx).trim()
                prefix = trimmed.substring(slashIdx + 1).trim().toIntOrNull() ?: return null
            } else {
                ipPart = trimmed
                prefix = 32
            }

            if (prefix !in MIN_SCANNABLE_PREFIX..32) return null
            val ipInt = ipv4ToInt(ipPart) ?: return null
            return fromIpAndPrefix(ipInt, prefix)
        }

        fun fromIpAndPrefix(ipInt: Int, prefixLength: Int): CidrSubnet? {
            if (prefixLength !in MIN_SCANNABLE_PREFIX..32) return null
            val mask = prefixToMask(prefixLength)
            return CidrSubnet(ipInt and mask, prefixLength)
        }

        fun slash24Containing(ipInt: Int): CidrSubnet =
            CidrSubnet(ipInt and prefixToMask(24), 24)

        fun prefixToMask(prefixLength: Int): Int =
            if (prefixLength <= 0) 0 else (-1 shl (32 - prefixLength))

        fun ipv4ToInt(ip: String): Int? {
            val parts = ip.trim().split(".")
            if (parts.size != 4) return null
            var acc = 0
            for (part in parts) {
                val octet = part.toIntOrNull() ?: return null
                if (octet !in 0..255) return null
                acc = (acc shl 8) or octet
            }
            return acc
        }

        fun intToIpv4(ip: Int): String =
            "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

        /**
         * Returns true for RFC 1918 private IPv4 ranges (10/8, 172.16/12, 192.168/16)
         * and RFC 6598 CGNAT (100.64/10, used by Tailscale/WireGuard setups).
         */
        fun isPrivateIpv4(ipInt: Int): Boolean {
            val b0 = (ipInt ushr 24) and 0xFF
            val b1 = (ipInt ushr 16) and 0xFF
            return when {
                b0 == 10 -> true
                b0 == 172 && b1 in 16..31 -> true
                b0 == 192 && b1 == 168 -> true
                b0 == 100 && b1 in 64..127 -> true
                else -> false
            }
        }

        fun inet4ToInt(address: Inet4Address): Int {
            val bytes = address.address
            return ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
        }
    }
}

data class VpnNetworkInfo(
    val isVpnActive: Boolean,
    val vpnInterfaceName: String? = null,
    val autoDetectedSubnets: List<CidrSubnet> = emptyList(),
    val dnsServers: List<String> = emptyList(),
    val localVpnIps: Set<String> = emptySet()
)

/**
 * Inspects Android's [ConnectivityManager] and [NetworkInterface]s to detect active
 * WireGuard / VPN tunnels and infer scannable remote LAN subnets from VPN routes,
 * private DNS servers, VPN link addresses, and previously saved ADB addresses.
 */
object VpnSubnetDetector {
    private const val TAG = "VpnSubnetDetector"

    fun detect(context: Context): VpnNetworkInfo {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return VpnNetworkInfo(isVpnActive = false)

        val subnets = LinkedHashSet<CidrSubnet>()
        val dnsServers = LinkedHashSet<String>()
        val localVpnIps = LinkedHashSet<String>()
        var isVpnActive = false
        var vpnInterfaceName: String? = null

        runCatching {
            @Suppress("DEPRECATION")
            val networks = cm.allNetworks.toMutableList()
            cm.activeNetwork?.let { active ->
                if (active !in networks) networks.add(0, active)
            }

            for (network in networks) {
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue

                isVpnActive = true
                val lp = cm.getLinkProperties(network) ?: continue
                if (vpnInterfaceName == null) {
                    vpnInterfaceName = lp.interfaceName
                }

                // 1. Explicit private routes (e.g., WireGuard AllowedIPs = 192.168.1.0/24)
                for (route in lp.routes) {
                    val dest = route.destination
                    val addr = dest.address as? Inet4Address ?: continue
                    val ipInt = CidrSubnet.inet4ToInt(addr)
                    if (!CidrSubnet.isPrivateIpv4(ipInt)) continue
                    val prefix = dest.prefixLength
                    if (prefix in CidrSubnet.MIN_SCANNABLE_PREFIX..32) {
                        CidrSubnet.fromIpAndPrefix(ipInt, prefix)?.let { subnets.add(it) }
                    }
                }

                // 2. Private DNS servers (e.g., home router 192.168.1.1 when AllowedIPs = 0.0.0.0/0)
                for (dns in lp.dnsServers) {
                    val addr = dns as? Inet4Address ?: continue
                    val ipInt = CidrSubnet.inet4ToInt(addr)
                    if (!CidrSubnet.isPrivateIpv4(ipInt)) continue
                    dnsServers.add(CidrSubnet.intToIpv4(ipInt))
                    subnets.add(CidrSubnet.slash24Containing(ipInt))
                }

                // 3. VPN interface's own link addresses (discovers other WG peers if /23../30)
                for (la in lp.linkAddresses) {
                    val addr = la.address as? Inet4Address ?: continue
                    val ipInt = CidrSubnet.inet4ToInt(addr)
                    localVpnIps.add(CidrSubnet.intToIpv4(ipInt))
                    if (!CidrSubnet.isPrivateIpv4(ipInt)) continue
                    val prefix = la.prefixLength
                    if (prefix in CidrSubnet.MIN_SCANNABLE_PREFIX..30) {
                        CidrSubnet.fromIpAndPrefix(ipInt, prefix)?.let { subnets.add(it) }
                    }
                }
            }
        }.onFailure { e ->
            AppLogger.w(TAG, "Failed to query ConnectivityManager for VPN info: ${e.message}")
        }

        // Also check kernel WireGuard interfaces (wg0, tun0) for rooted devices where TRANSPORT_VPN may not be set
        if (!isVpnActive) {
            runCatching {
                val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                for (iface in interfaces) {
                    if (!iface.isUp || iface.isLoopback) continue
                    val name = iface.name.lowercase()
                    if (name.startsWith("wg") || name.startsWith("tun") || name.startsWith("tailscale")) {
                        isVpnActive = true
                        if (vpnInterfaceName == null) vpnInterfaceName = iface.name
                        for (ifAddr in iface.interfaceAddresses) {
                            val addr = ifAddr.address as? Inet4Address ?: continue
                            val ipInt = CidrSubnet.inet4ToInt(addr)
                            localVpnIps.add(CidrSubnet.intToIpv4(ipInt))
                            val prefix = ifAddr.networkPrefixLength.toInt()
                            if (CidrSubnet.isPrivateIpv4(ipInt) && prefix in CidrSubnet.MIN_SCANNABLE_PREFIX..30) {
                                CidrSubnet.fromIpAndPrefix(ipInt, prefix)?.let { subnets.add(it) }
                            }
                        }
                    }
                }
            }
        }

        // 4. Previously saved private ADB IPs -> infer their /24 home subnets when VPN is active
        if (isVpnActive) {
            for (savedIp in SavedAdbAddresses.getAllIps(context)) {
                val ipInt = CidrSubnet.ipv4ToInt(savedIp) ?: continue
                if (CidrSubnet.isPrivateIpv4(ipInt)) {
                    subnets.add(CidrSubnet.slash24Containing(ipInt))
                }
            }
        }

        AppLogger.i(
            TAG,
            "VPN active=$isVpnActive (iface=$vpnInterfaceName), subnets=${subnets.map { it.cidr }}, dns=$dnsServers"
        )

        return VpnNetworkInfo(
            isVpnActive = isVpnActive,
            vpnInterfaceName = vpnInterfaceName,
            autoDetectedSubnets = subnets.toList(),
            dnsServers = dnsServers.toList(),
            localVpnIps = localVpnIps
        )
    }

    /**
     * Collects all local IPv4 addresses currently assigned to this device so we avoid
     * scanning ourselves over the VPN subnet.
     */
    fun getAllLocalIpv4Addresses(): Set<String> {
        val result = HashSet<String>()
        result.add("127.0.0.1")
        runCatching {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (iface in interfaces) {
                for (addr in iface.inetAddresses.toList()) {
                    if (addr is Inet4Address) {
                        addr.hostAddress?.let { result.add(it) }
                    }
                }
            }
        }
        return result
    }
}

/**
 * SharedPreferences-backed persistence for user-configured VPN / remote subnets (CIDR strings).
 */
object SavedVpnSubnets {
    private const val PREFS_NAME = "adb_vpn_subnets"
    private const val KEY_SUBNETS = "subnets"
    private const val DELIMITER = "|"
    private const val MAX_SAVED = 10

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun getAll(context: Context): List<CidrSubnet> {
        val raw = prefs(context).getString(KEY_SUBNETS, null) ?: return emptyList()
        return raw.split(DELIMITER)
            .mapNotNull { CidrSubnet.parse(it) }
            .distinct()
    }

    fun add(context: Context, input: String): CidrSubnet? {
        val parsed = CidrSubnet.parse(input) ?: return null
        val current = getAll(context).map { it.cidr }.toMutableList()
        current.remove(parsed.cidr)
        current.add(0, parsed.cidr)
        while (current.size > MAX_SAVED) current.removeAt(current.lastIndex)
        prefs(context).edit().putString(KEY_SUBNETS, current.joinToString(DELIMITER)).apply()
        return parsed
    }

    fun remove(context: Context, cidr: String) {
        val current = getAll(context).map { it.cidr }.toMutableList()
        if (current.remove(cidr)) {
            prefs(context).edit().putString(KEY_SUBNETS, current.joinToString(DELIMITER)).apply()
        }
    }
}
