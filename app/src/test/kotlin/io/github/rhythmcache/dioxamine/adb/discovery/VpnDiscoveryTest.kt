package io.github.rhythmcache.dioxamine.adb.discovery

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class VpnDiscoveryTest {

    @Test
    fun `parse CIDR normalizes host bits and expands slash24`() {
        val subnet = CidrSubnet.parse("192.168.1.42/24")
        assertNotNull(subnet)
        assertEquals("192.168.1.0/24", subnet!!.cidr)
        assertEquals(254, subnet.hostCount)
        val hosts = subnet.hostIps()
        assertEquals(254, hosts.size)
        assertEquals("192.168.1.1", hosts.first())
        assertEquals("192.168.1.254", hosts.last())
    }

    @Test
    fun `parse supports single IP and 3-octet prefix shorthand`() {
        val single = CidrSubnet.parse("10.8.0.5")
        assertNotNull(single)
        assertEquals("10.8.0.5/32", single!!.cidr)
        assertEquals(listOf("10.8.0.5"), single.hostIps())

        val prefix3 = CidrSubnet.parse("192.168.50")
        assertNotNull(prefix3)
        assertEquals("192.168.50.0/24", prefix3!!.cidr)

        val prefix3Dot = CidrSubnet.parse("192.168.50.")
        assertNotNull(prefix3Dot)
        assertEquals("192.168.50.0/24", prefix3Dot!!.cidr)
    }

    @Test
    fun `parse rejects oversized subnets and malformed inputs`() {
        assertNull(CidrSubnet.parse("10.0.0.0/8"))
        assertNull(CidrSubnet.parse("192.168.0.0/16"))
        assertNull(CidrSubnet.parse("100.64.0.0/10"))
        assertNull(CidrSubnet.parse("192.168.1.0/22"))
        assertNull(CidrSubnet.parse("not-an-ip"))
        assertNull(CidrSubnet.parse("999.1.1.1/24"))
        assertNull(CidrSubnet.parse(""))
    }

    @Test
    fun `isPrivateIpv4 identifies RFC1918 and CGNAT correctly`() {
        assertTrue(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("192.168.1.1")!!))
        assertTrue(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("10.8.0.2")!!))
        assertTrue(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("172.16.0.1")!!))
        assertTrue(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("172.31.255.254")!!))
        assertTrue(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("100.64.0.1")!!))

        assertFalse(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("8.8.8.8")!!))
        assertFalse(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("1.1.1.1")!!))
        assertFalse(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("172.32.0.1")!!))
        assertFalse(CidrSubnet.isPrivateIpv4(CidrSubnet.ipv4ToInt("127.0.0.1")!!))
    }

    @Test
    fun `buildDnsQuery produces valid PTR query wire format`() {
        val packet = UnicastMdnsProber.buildDnsQuery(0x1234, "_adb-tls-connect._tcp.local", 12)
        assertEquals(0x12, packet[0].toInt() and 0xFF)
        assertEquals(0x34, packet[1].toInt() and 0xFF)
        assertEquals(0x00, packet[2].toInt() and 0xFF)
        assertEquals(0x01, packet[5].toInt() and 0xFF) // QDCOUNT = 1

        val decoded = UnicastMdnsProber.readDnsName(packet, 12)
        assertNotNull(decoded)
        assertEquals("_adb-tls-connect._tcp.local", decoded!!.first)
    }

    @Test
    fun `parseDnsResponse decodes PTR SRV and A records with compression`() {
        val buf = ByteArrayOutputStream()
        // Header: ID=0x4100, Flags=0x8400 (Response, AA), QD=0, AN=1, NS=0, AR=2
        buf.write(byteArrayOf(0x41, 0x00, 0x84.toByte(), 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02))

        fun writeName(name: String) {
            for (label in name.split(".")) {
                val b = label.toByteArray()
                buf.write(b.size)
                buf.write(b)
            }
            buf.write(0)
        }

        val serviceDomainOffset = buf.size()
        writeName("_adb-tls-connect._tcp.local")
        // PTR record: type=12, class=1, ttl=120
        buf.write(byteArrayOf(0x00, 12, 0x00, 0x01, 0x00, 0x00, 0x00, 120))
        val instanceLabel = "adb-PIXEL7-abc123"
        val rdataLen = 1 + instanceLabel.length + 2 // label + compression pointer to serviceDomainOffset
        buf.write(byteArrayOf((rdataLen ushr 8).toByte(), rdataLen.toByte()))
        val instanceNameOffset = buf.size()
        buf.write(instanceLabel.length)
        buf.write(instanceLabel.toByteArray())
        buf.write(byteArrayOf((0xC0 or (serviceDomainOffset ushr 8)).toByte(), (serviceDomainOffset and 0xFF).toByte()))

        // SRV record in AR: owner = pointer to instanceNameOffset
        buf.write(byteArrayOf((0xC0 or (instanceNameOffset ushr 8)).toByte(), (instanceNameOffset and 0xFF).toByte()))
        buf.write(byteArrayOf(0x00, 33, 0x00, 0x01, 0x00, 0x00, 0x00, 120))
        val targetHost = "pixel7.local"
        val targetBytes = ByteArrayOutputStream().apply {
            for (l in targetHost.split(".")) {
                write(l.length)
                write(l.toByteArray())
            }
            write(0)
        }.toByteArray()
        val srvLen = 6 + targetBytes.size
        buf.write(byteArrayOf((srvLen ushr 8).toByte(), srvLen.toByte()))
        // priority=0, weight=0, port=38421 (0x9615)
        buf.write(byteArrayOf(0x00, 0x00, 0x00, 0x00, 0x96.toByte(), 0x15))
        buf.write(targetBytes)

        // A record in AR: owner = pixel7.local -> 192.168.1.42
        writeName(targetHost)
        buf.write(byteArrayOf(0x00, 1, 0x00, 0x01, 0x00, 0x00, 0x00, 120, 0x00, 0x04))
        buf.write(byteArrayOf(192.toByte(), 168.toByte(), 1, 42))

        val parsed = UnicastMdnsProber.parseDnsResponse(buf.toByteArray())
        assertNotNull(parsed)
        assertEquals(1, parsed!!.ptrTargets.size)
        assertEquals("_adb-tls-connect._tcp.local", parsed.ptrTargets[0].first)
        assertEquals("adb-PIXEL7-abc123._adb-tls-connect._tcp.local", parsed.ptrTargets[0].second)

        val srv = parsed.srvRecords["adb-pixel7-abc123._adb-tls-connect._tcp.local"]
        assertNotNull(srv)
        assertEquals("pixel7.local", srv!!.first)
        assertEquals(38421, srv.second)

        assertEquals(listOf("192.168.1.42"), parsed.aRecords["pixel7.local"])
        assertEquals(
            "adb-PIXEL7-abc123",
            UnicastMdnsProber.extractInstanceName("adb-PIXEL7-abc123._adb-tls-connect._tcp.local")
        )
    }

    @Test
    fun `classifyAdbResponseHeader distinguishes STLS, TCP, and non-ADB headers`() {
        fun makeHeader(cmd: Int, magic: Int = cmd xor -1): ByteArray {
            val buf = java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN)
            buf.putInt(cmd)
            buf.putInt(0x01000001)
            buf.putInt(0)
            buf.putInt(0)
            buf.putInt(0)
            buf.putInt(magic)
            return buf.array()
        }

        assertEquals(AdbServiceType.TLS_CONNECT, HostAdbPortScanner.classifyAdbResponseHeader(makeHeader(0x534c5453)))
        assertEquals(AdbServiceType.TCP, HostAdbPortScanner.classifyAdbResponseHeader(makeHeader(0x4e584e43)))
        assertEquals(AdbServiceType.TCP, HostAdbPortScanner.classifyAdbResponseHeader(makeHeader(0x48545541)))
        assertNull(HostAdbPortScanner.classifyAdbResponseHeader(makeHeader(0x534c5453, magic = 0)))
        assertNull(HostAdbPortScanner.classifyAdbResponseHeader("HTTP/1.1 200 OK\r\n\r\n123456".toByteArray()))
    }

    @Test
    fun `scanHostPorts detects mock Wireless Debugging STLS port via NIO Selector`() {
        val server = java.net.ServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
        val targetPort = server.localPort
        val stlsHeader = java.nio.ByteBuffer.allocate(24).order(java.nio.ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0x534c5453) // A_STLS
            putInt(0x01000000)
            putInt(0)
            putInt(0)
            putInt(0)
            putInt(0x534c5453 xor -1)
        }.array()

        val serverThread = Thread {
            runCatching {
                // First connection is NIO probe (closes immediately), second is verifyAdbPort
                repeat(2) {
                    val client = server.accept()
                    Thread {
                        client.use { s ->
                            runCatching {
                                s.soTimeout = 1000
                                val req = ByteArray(24)
                                val n = s.getInputStream().read(req)
                                if (n > 0) {
                                    s.getOutputStream().write(stlsHeader)
                                    s.getOutputStream().flush()
                                }
                            }
                        }
                    }.start()
                }
            }
        }
        serverThread.start()

        try {
            val found = mutableListOf<Pair<Int, AdbServiceType>>()
            val startPort = (targetPort - 10).coerceAtLeast(1024)
            val endPort = (targetPort + 10).coerceAtMost(65535)
            kotlinx.coroutines.runBlocking {
                HostAdbPortScanner.scanHostPorts(
                    host = "127.0.0.1",
                    portRange = startPort..endPort,
                    maxInFlight = 16,
                    connectTimeoutMs = 300L,
                    stopOnFirstTls = true,
                    onFound = { port, type -> found.add(port to type) }
                )
            }
            assertEquals(listOf(targetPort to AdbServiceType.TLS_CONNECT), found)
        } finally {
            runCatching { server.close() }
            serverThread.join(1000)
        }
    }
}
