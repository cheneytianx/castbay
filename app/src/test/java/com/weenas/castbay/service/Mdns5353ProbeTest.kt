package com.weenas.castbay.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class Mdns5353ProbeTest {
    private val instance = "CastBay Dev (TV)"
    private val fullName = "$instance._airplay._tcp.local"

    private val zone = MdnsZone(
        host = "castbay-test",
        addresses = { listOf(byteArrayOf(10, 1, 1, 152.toByte())) },
        services = listOf(
            MdnsService("_airplay._tcp", instance, 7000, linkedMapOf("deviceid" to "AA:BB")),
            MdnsService("_raop._tcp", "AABB@$instance", 7000, linkedMapOf("ft" to "0x1"))
        )
    )

    // ---- the question

    @Test
    fun `the query is a standard PTR question from a zero header`() {
        val query = Mdns5353Packets.query()
        // ID 0, flags 0 (a query, no known-answer records), QDCOUNT 1, no other records.
        assertTrue(
            query.copyOfRange(0, 12).contentEquals(byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        )
        // QNAME _airplay._tcp.local, QTYPE PTR, QCLASS IN without the unicast-response bit.
        val expected = encodeName("_airplay._tcp.local") + byteArrayOf(0, 12, 0, 1)
        assertTrue(query.copyOfRange(12, query.size).contentEquals(expected))
        assertEquals(37, query.size)
    }

    @Test
    fun `the service type to ask for can be chosen`() {
        val query = Mdns5353Packets.query("_raop._tcp")
        assertTrue(query.copyOfRange(12, query.size).contentEquals(encodeName("_raop._tcp.local") + byteArrayOf(0, 12, 0, 1)))
    }

    // ---- what counts as an answer

    @Test
    fun `an answer from the built-in zone names our instance and a foreign one does not`() {
        val response = zone.answer(Mdns5353Packets.query())
        assertNotNull(response)
        assertTrue(Mdns5353Packets.mentions(response!!, fullName))
        assertTrue(Mdns5353Packets.mentions(response, fullName.uppercase()))
        assertTrue(Mdns5353Packets.mentions(response, "$fullName."))
        assertFalse(Mdns5353Packets.mentions(response, "Living Room._airplay._tcp.local"))
        // The Mac's own AirPlay receiver answering the same question must not pass as ours.
        assertFalse(Mdns5353Packets.mentions(response, "CHENEYTIAN-MC1._airplay._tcp.local"))
    }

    @Test
    fun `a compressed PTR target is followed to our instance name`() {
        // One question (_airplay._tcp.local at offset 12), then a PTR answer whose owner and
        // target both point back into it: target = "TV" + pointer to offset 12.
        val out = ByteArrayOutputStream()
        out.write(header(flags = 0x8400, qd = 1, an = 1))
        out.write(encodeName("_airplay._tcp.local"))
        out.write(byteArrayOf(0, 12, 0, 1))
        val rdata = byteArrayOf(2) + "TV".toByteArray() + byteArrayOf(0xC0.toByte(), 12)
        out.write(byteArrayOf(0xC0.toByte(), 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, rdata.size.toByte()))
        out.write(rdata)
        assertTrue(Mdns5353Packets.mentions(out.toByteArray(), "TV._airplay._tcp.local"))
        assertFalse(Mdns5353Packets.mentions(out.toByteArray(), fullName))
    }

    @Test
    fun `the instance's own SRV or TXT record also counts`() {
        val out = ByteArrayOutputStream()
        out.write(header(flags = 0x8400, qd = 0, an = 0, ar = 1))
        out.write(rr(encodeName(fullName), type = 16, cls = 0x8001, data = byteArrayOf(0)))
        assertTrue(Mdns5353Packets.mentions(out.toByteArray(), fullName))
        assertFalse(Mdns5353Packets.mentions(out.toByteArray(), "TV._airplay._tcp.local"))
    }

    @Test
    fun `a query, an announcement for other services and non-IN records do not count`() {
        // Our own query looping back is not a response.
        assertFalse(Mdns5353Packets.mentions(Mdns5353Packets.query(), fullName))
        // A response carrying only the RAOP record of this receiver does not name the AirPlay instance.
        val raop = zone.answer(Mdns5353Packets.query("_raop._tcp"))!!
        assertFalse(Mdns5353Packets.mentions(raop, fullName))
        // A PTR record in a class other than IN is ignored even if it names us.
        val out = ByteArrayOutputStream()
        out.write(header(flags = 0x8400, qd = 0, an = 1))
        out.write(rr(encodeName("_airplay._tcp.local"), type = 12, cls = 3, data = encodeName(fullName)))
        assertFalse(Mdns5353Packets.mentions(out.toByteArray(), fullName))
    }

    @Test
    fun `a goodbye record with zero lifetime does not count`() {
        // The zone's TTL 0 announcement is what is sent when the responder stops.
        assertFalse(Mdns5353Packets.mentions(zone.announcement(0), fullName))
        val bye = header(flags = 0x8400, qd = 0, an = 1) +
            rr(encodeName("_airplay._tcp.local"), type = 12, cls = 1, data = encodeName(fullName), ttl = 0)
        assertFalse(Mdns5353Packets.mentions(bye, fullName))
        val hello = header(flags = 0x8400, qd = 0, an = 1) +
            rr(encodeName("_airplay._tcp.local"), type = 12, cls = 1, data = encodeName(fullName), ttl = 120)
        assertTrue(Mdns5353Packets.mentions(hello, fullName))
    }

    // ---- hostile input: anything can arrive on a multicast socket

    @Test
    fun `garbage and truncation never make the matcher throw`() {
        val good = zone.answer(Mdns5353Packets.query())!!
        for (cut in good.indices) Mdns5353Packets.mentions(good.copyOf(cut), fullName)
        val random = java.util.Random(20261229)
        repeat(20_000) {
            val packet = ByteArray(random.nextInt(300)).also { random.nextBytes(it) }
            Mdns5353Packets.mentions(packet, fullName)
        }
        // A pointer that points at itself is refused instead of followed for ever.
        val loop = header(flags = 0x8400, qd = 0, an = 1) +
            byteArrayOf(0xC0.toByte(), 12, 0, 12, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0.toByte(), 12)
        assertFalse(Mdns5353Packets.mentions(loop, fullName))
    }

    // ---- helpers

    private fun header(flags: Int, qd: Int, an: Int, ns: Int = 0, ar: Int = 0): ByteArray =
        u16(0) + u16(flags) + u16(qd) + u16(an) + u16(ns) + u16(ar)

    private fun rr(owner: ByteArray, type: Int, cls: Int, data: ByteArray, ttl: Int = 120): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(owner)
        out.write(u16(type))
        out.write(u16(cls))
        out.write(byteArrayOf((ttl shr 24).toByte(), (ttl shr 16).toByte(), (ttl shr 8).toByte(), ttl.toByte()))
        out.write(u16(data.size))
        out.write(data)
        return out.toByteArray()
    }

    private fun u16(value: Int): ByteArray = byteArrayOf((value shr 8).toByte(), value.toByte())

    private fun encodeName(dotted: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in dotted.split('.')) {
            if (label.isEmpty()) continue
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        return out.toByteArray()
    }
}
