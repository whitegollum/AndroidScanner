// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.core.common.net

import kotlinx.serialization.KSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** IPv4 como texto ("192.168.1.1") en el historial y los informes JSON (§7.6). */
object Ipv4AddressSerializer : KSerializer<Ipv4Address> {
    override val descriptor = PrimitiveSerialDescriptor("Ipv4Address", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: Ipv4Address) = encoder.encodeString(value.toString())
    override fun deserialize(decoder: Decoder): Ipv4Address = Ipv4Address.parse(decoder.decodeString())
}

object Ipv4CidrSerializer : KSerializer<Ipv4Cidr> {
    override val descriptor = PrimitiveSerialDescriptor("Ipv4Cidr", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: Ipv4Cidr) = encoder.encodeString(value.toString())
    override fun deserialize(decoder: Decoder): Ipv4Cidr = Ipv4Cidr.parse(decoder.decodeString())
}
