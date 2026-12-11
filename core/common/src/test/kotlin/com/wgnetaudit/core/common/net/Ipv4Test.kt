// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource

class Ipv4AddressTest {

    @Test
    fun `parsea y formatea ida y vuelta`() {
        listOf("0.0.0.0", "192.168.1.1", "10.0.0.255", "255.255.255.255").forEach {
            assertEquals(it, Ipv4Address.parse(it).toString())
        }
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "a.b.c.d", "1..2.3", "-1.2.3.4"])
    fun `rechaza direcciones mal formadas`(text: String) {
        assertNull(Ipv4Address.parseOrNull(text))
    }

    @Test
    fun `bytes ida y vuelta`() {
        val ip = Ipv4Address.parse("172.31.200.7")
        assertEquals(ip, Ipv4Address.fromBytes(ip.toBytes()))
    }

    @Test
    fun `compara como sin signo`() {
        assertTrue(Ipv4Address.parse("200.0.0.1") > Ipv4Address.parse("10.0.0.1"))
    }
}

class Ipv4CidrTest {

    @Test
    fun `normaliza a la direccion de red`() {
        val cidr = Ipv4Cidr.of(Ipv4Address.parse("192.168.1.57"), 24)
        assertEquals("192.168.1.0/24", cidr.toString())
        assertEquals("192.168.1.255", cidr.broadcast.toString())
    }

    @Test
    fun `cuenta hosts`() {
        assertEquals(254, Ipv4Cidr.parse("192.168.1.0/24").hostCount)
        assertEquals(1022, Ipv4Cidr.parse("10.0.0.0/22").hostCount)
        assertEquals(2, Ipv4Cidr.parse("10.0.0.0/31").hostCount)
        assertEquals(1, Ipv4Cidr.parse("10.0.0.7/32").hostCount)
    }

    @Test
    fun `enumera hosts sin red ni broadcast`() {
        val hosts = Ipv4Cidr.parse("192.168.1.0/30").hosts().map { it.toString() }.toList()
        assertEquals(listOf("192.168.1.1", "192.168.1.2"), hosts)
    }

    @Test
    fun `pertenencia de direcciones y bloques`() {
        val net = Ipv4Cidr.parse("172.16.0.0/12")
        assertTrue(Ipv4Address.parse("172.31.255.255") in net)
        assertFalse(Ipv4Address.parse("172.32.0.0") in net)
        assertTrue(Ipv4Cidr.parse("172.20.1.0/24") in net)
        assertFalse(Ipv4Cidr.parse("172.0.0.0/8") in net)
    }

    @Test
    fun `prefijo cero y prefijo invalido`() {
        assertEquals(1L shl 32, Ipv4Cidr.parse("0.0.0.0/0").size)
        assertThrows<IllegalArgumentException> { Ipv4Cidr.parse("10.0.0.0/33") }
        assertThrows<IllegalArgumentException> { Ipv4Cidr.parse("10.0.0.0") }
    }
}

class AddressRangesTest {

    @ParameterizedTest
    @ValueSource(strings = ["10.1.2.3", "172.16.0.1", "192.168.0.10", "100.64.1.1", "169.254.10.10"])
    fun `rangos locales son auditables`(ip: String) {
        assertTrue(AddressRanges.isAuditable(Ipv4Address.parse(ip)))
    }

    @ParameterizedTest
    @ValueSource(strings = ["8.8.8.8", "172.32.0.1", "192.169.0.1", "1.1.1.1", "100.128.0.1"])
    fun `direcciones publicas no son auditables`(ip: String) {
        assertFalse(AddressRanges.isAuditable(Ipv4Address.parse(ip)))
    }

    @Test
    fun `un bloque que se sale del rango privado no es auditable`() {
        assertTrue(AddressRanges.isAuditable(Ipv4Cidr.parse("192.168.0.0/16")))
        assertFalse(AddressRanges.isAuditable(Ipv4Cidr.parse("192.168.0.0/15")))
    }
}
