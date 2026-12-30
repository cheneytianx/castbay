package com.weenas.castbay.service

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.util.Locale

/**
 * Asks the local network the way macOS's mDNSResponder (and other standard mDNS browsers) do:
 * a plain PTR question sent from UDP source port 5353, re-sent every 500 ms inside the wait so a
 * single lost multicast packet on Wi-Fi does not read as "nothing answers".
 *
 * Android's NsdManager on some old TVs answers only queries from an ephemeral source port, so a
 * service it registered can be browsed by NsdManager itself yet stays invisible to macOS. When
 * [AirPlayDiscoveryAdvertiser]'s self-check sees its own candidates but `resolveService` never
 * completes, this probe tells the two cases apart: an answer naming our service means the records
 * on :5353 are reachable and NSD can stay; no answer means the receiver should announce with
 * [MdnsResponder] instead.
 */
internal class Mdns5353Probe(private val timeoutMs: Long = DEFAULT_TIMEOUT_MS) {
    sealed interface Result {
        /** A response named our service: what is published on :5353 answers standard queries. */
        data object Answered : Result

        /** Queries went out, but nothing naming our service came back within [timeoutMs]. */
        data object NoAnswer : Result

        /**
         * The probe could not run (for example :5353 could not be bound, no interface joined, or
         * the socket failed while receiving); it says nothing about what is on :5353.
         */
        data class Unavailable(val reason: String) : Result
    }

    fun probe(instanceName: String, serviceType: String = AirPlayDiscoveryAdvertiser.AIRPLAY): Result {
        val expectedFullName = Mdns5353Packets.fullName(instanceName, serviceType)
        val socket = try {
            MulticastSocket(null).apply {
                reuseAddress = true
                bind(InetSocketAddress(PORT))
                timeToLive = 255
            }
        } catch (error: Exception) {
            return Result.Unavailable("bind :$PORT failed: ${error.message ?: error.javaClass.simpleName}")
        }
        try {
            val nics = interfaces()
            val joined = nics.count { nic ->
                runCatching { socket.joinGroup(InetSocketAddress(GROUP, PORT), nic); true }.getOrDefault(false)
            }
            if (joined == 0) return Result.Unavailable("no multicast interface")
            val query = Mdns5353Packets.query(serviceType)
            val buffer = ByteArray(9000)
            val startNs = System.nanoTime()
            val deadlineNs = startNs + timeoutMs * 1_000_000
            var sends = 0
            while (true) {
                val now = System.nanoTime()
                val nextSendNs = startNs + sends * RESEND_INTERVAL_MS * 1_000_000
                if (now >= nextSendNs && now < deadlineNs) {
                    val delivered = sendQuery(socket, nics, query)
                    if (!delivered && sends == 0) return Result.Unavailable("could not send the query")
                    sends++
                    continue
                }
                if (now >= deadlineNs) {
                    return if (sends == 0) Result.Unavailable("could not send the query") else Result.NoAnswer
                }
                val waitUntilNs = minOf(deadlineNs, startNs + sends * RESEND_INTERVAL_MS * 1_000_000)
                socket.soTimeout = ((waitUntilNs - now + 999_999) / 1_000_000)
                    .coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (error: Exception) {
                    return Result.Unavailable(error.message ?: error.javaClass.simpleName)
                }
                if (Mdns5353Packets.mentions(packet.data.copyOf(packet.length), expectedFullName)) {
                    return Result.Answered
                }
            }
        } catch (error: Exception) {
            return Result.Unavailable(error.message ?: error.javaClass.simpleName)
        } finally {
            runCatching { socket.close() }
        }
    }

    /** Sends [query] once on every interface; true when at least one send went out. */
    private fun sendQuery(socket: MulticastSocket, nics: List<NetworkInterface>, query: ByteArray): Boolean =
        nics.count { nic ->
            runCatching {
                socket.networkInterface = nic
                socket.send(DatagramPacket(query, query.size, GROUP, PORT))
                true
            }.getOrDefault(false)
        } > 0

    /** Every up, non-loopback IPv4 interface, as [MdnsResponder] announces on. */
    private fun interfaces(): List<NetworkInterface> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList().filter {
            it.isUp && !it.isLoopback && it.supportsMulticast() && !it.isPointToPoint &&
                it.inetAddresses.toList().any { a -> a is Inet4Address && !a.isLinkLocalAddress }
        }
    }.getOrDefault(emptyList())

    companion object {
        const val PORT = 5353
        const val DEFAULT_TIMEOUT_MS = 1_500L
        private const val RESEND_INTERVAL_MS = 500L
        private val GROUP: InetAddress = InetAddress.getByName("224.0.0.251")
    }
}

/** Wire format of the one question [Mdns5353Probe] sends, and what counts as its answer. Pure. */
internal object Mdns5353Packets {
    private const val TYPE_PTR = 12
    private const val TYPE_SRV = 33
    private const val TYPE_TXT = 16
    private const val CLASS_IN = 1
    private const val FLAG_RESPONSE = 0x8000
    private const val CACHE_FLUSH_MASK = 0x8000

    /** "Name._airplay._tcp.local", the name a matching response has to carry. */
    fun fullName(instanceName: String, serviceType: String): String =
        "${instanceName.trimEnd('.')}.${serviceType.trimEnd('.')}.local"

    /**
     * A standard mDNS query (QR clear, no known-answer records, QCLASS IN without the unicast
     * bit), the same shape macOS's mDNSResponder sends from :5353.
     */
    fun query(serviceType: String = AirPlayDiscoveryAdvertiser.AIRPLAY): ByteArray {
        val out = ByteArrayOutputStream()
        // ID 0, flags 0, one question, no answer/authority/additional records.
        out.write(byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        out.write(name(serviceType.trimEnd('.') + ".local"))
        out.write(byteArrayOf(0, TYPE_PTR.toByte(), 0, CLASS_IN.toByte()))
        return out.toByteArray()
    }

    /**
     * True when [response] is a DNS response that names [expectedFullName]: a PTR record pointing
     * at it, or its own SRV/TXT records (normally in the additional section). Records for other
     * receivers on the same network, our own looped-back query, and goodbye records (TTL 0) do
     * not match.
     */
    fun mentions(response: ByteArray, expectedFullName: String): Boolean {
        if (response.size < 12) return false
        if (u16(response, 2) and FLAG_RESPONSE == 0) return false
        val expected = normalize(expectedFullName)
        val questions = u16(response, 4)
        val records = u16(response, 6) + u16(response, 8) + u16(response, 10)
        var pos = 12
        repeat(questions) {
            pos = (readName(response, pos) ?: return false).second + 4
            if (pos > response.size) return false
        }
        repeat(records) {
            val (owner, afterOwner) = readName(response, pos) ?: return false
            if (afterOwner + 10 > response.size) return false
            val type = u16(response, afterOwner)
            val cls = u16(response, afterOwner + 2)
            val ttl = u32(response, afterOwner + 4)
            val length = u16(response, afterOwner + 8)
            val dataStart = afterOwner + 10
            val end = dataStart + length
            if (end > response.size) return false
            if (ttl != 0 && (cls and CACHE_FLUSH_MASK.inv()) == CLASS_IN) {
                when {
                    type == TYPE_PTR -> {
                        val target = readName(response, dataStart)?.first
                        if (target != null && normalize(target) == expected) return true
                    }
                    normalize(owner) == expected && (type == TYPE_SRV || type == TYPE_TXT) -> return true
                }
            }
            pos = end
        }
        return false
    }

    // ---- wire format

    private fun normalize(name: String): String = name.trimEnd('.').lowercase(Locale.ROOT)

    /** A name as DNS labels, without compression. */
    private fun name(dotted: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in dotted.split('.')) {
            if (label.isEmpty()) continue
            val bytes = label.toByteArray(Charsets.UTF_8).let { if (it.size > 63) it.copyOf(63) else it }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }

    /** Reads a possibly compressed name at [start]; returns the name and the position after it. */
    private fun readName(data: ByteArray, start: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = start
        var end = -1
        var jumps = 0
        while (true) {
            if (pos >= data.size) return null
            val length = data[pos].toInt() and 0xFF
            when {
                length == 0 -> {
                    if (end < 0) end = pos + 1
                    return labels.joinToString(".") to end
                }
                length and 0xC0 == 0xC0 -> {
                    if (pos + 1 >= data.size || ++jumps > 8) return null
                    if (end < 0) end = pos + 2
                    pos = ((length and 0x3F) shl 8) or (data[pos + 1].toInt() and 0xFF)
                }
                length > 63 -> return null
                else -> {
                    if (pos + 1 + length > data.size) return null
                    labels += String(data, pos + 1, length, Charsets.UTF_8)
                    pos += 1 + length
                }
            }
        }
    }

    private fun u16(data: ByteArray, at: Int) =
        ((data[at].toInt() and 0xFF) shl 8) or (data[at + 1].toInt() and 0xFF)

    private fun u32(data: ByteArray, at: Int) =
        ((data[at].toInt() and 0xFF) shl 24) or ((data[at + 1].toInt() and 0xFF) shl 16) or
            ((data[at + 2].toInt() and 0xFF) shl 8) or (data[at + 3].toInt() and 0xFF)
}
