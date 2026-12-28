package io.github.rhythmcache.dioxamine.adb.discovery

import android.content.Context
import androidx.lifecycle.ViewModel

class AdbDiscoveryViewModel(context: Context) : ViewModel() {
    private val nsd = NsdAdbDiscovery(context)
    private val vpnScanner = VpnAdbScanner(context)

    val devices: Map<String, DiscoveredAdbDevice>
        get() {
            val merged = LinkedHashMap<String, DiscoveredAdbDevice>()
            val seenEndpoints = HashSet<String>()

            // NSD & localhost entries take precedence
            for ((key, device) in nsd.discovered) {
                merged[key] = device
                seenEndpoints.add("${device.host}:${device.port}|${device.type.serviceType}")
            }

            // Append VPN / subnet-discovered entries that are not already present
            for ((key, device) in vpnScanner.discovered) {
                val endpointKey = "${device.host}:${device.port}|${device.type.serviceType}"
                if (seenEndpoints.add(endpointKey)) {
                    merged["vpn|$key"] = device
                }
            }
            return merged
        }

    val isVpnActive: Boolean get() = vpnScanner.isVpnActive
    val vpnInterfaceName: String? get() = vpnScanner.vpnInterfaceName
    val isVpnScanning: Boolean get() = vpnScanner.isScanning
    val autoDetectedSubnets: List<CidrSubnet> get() = vpnScanner.autoDetectedSubnets
    val customSubnets: List<CidrSubnet> get() = vpnScanner.customSubnets
    val activeSubnets: List<CidrSubnet> get() = vpnScanner.activeSubnets
    val scannedHosts: Int get() = vpnScanner.scannedHosts
    val totalHosts: Int get() = vpnScanner.totalHosts
    val portScanHost: String? get() = vpnScanner.portScanHost
    val scannedPorts: Int get() = vpnScanner.scannedPorts
    val totalPorts: Int get() = vpnScanner.totalPorts

    fun startDiscovery() {
        nsd.start()
        vpnScanner.start()
    }

    fun stopDiscovery() {
        nsd.stop()
        vpnScanner.stop()
    }

    fun rescanVpn() = vpnScanner.rescan()

    fun addCustomSubnet(cidr: String): CidrSubnet? = vpnScanner.addCustomSubnet(cidr)

    fun removeCustomSubnet(cidr: String) = vpnScanner.removeCustomSubnet(cidr)

    override fun onCleared() {
        super.onCleared()
        nsd.stop()
        vpnScanner.dispose()
    }
}
