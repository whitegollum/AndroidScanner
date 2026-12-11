// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.bruce

import com.wgnetaudit.interact.bruce.ArgKind.CHOICE
import com.wgnetaudit.interact.bruce.ArgKind.HEX
import com.wgnetaudit.interact.bruce.ArgKind.INT
import com.wgnetaudit.interact.bruce.ArgKind.PATH
import com.wgnetaudit.interact.bruce.ArgKind.TEXT
import com.wgnetaudit.interact.bruce.BruceCategory.AUDIO
import com.wgnetaudit.interact.bruce.BruceCategory.GPIO
import com.wgnetaudit.interact.bruce.BruceCategory.INFRARED
import com.wgnetaudit.interact.bruce.BruceCategory.POWER
import com.wgnetaudit.interact.bruce.BruceCategory.SCRIPTS
import com.wgnetaudit.interact.bruce.BruceCategory.STORAGE
import com.wgnetaudit.interact.bruce.BruceCategory.SUB_GHZ
import com.wgnetaudit.interact.bruce.BruceCategory.SYSTEM

/**
 * Catálogo de comandos para una versión de la CLI (D-B03). Se versiona porque el firmware cambia de
 * repositorio y de sintaxis entre versiones.
 */
data class BruceCatalog(val version: String, val source: String, val commands: List<BruceCommand>) {
    init {
        require(commands.map { it.id }.toSet().size == commands.size) { "Identificadores repetidos" }
    }

    fun byCategory(category: BruceCategory): List<BruceCommand> = commands.filter { it.category == category }

    operator fun get(id: String): BruceCommand? = commands.firstOrNull { it.id == id }

    companion object {
        /**
         * Escrito a partir de la documentación pública de la CLI serie (wiki.bruce.computer, "Serial", revisión
         * del 2026-09-04), leída como especificación de interfaz; no deriva de código del firmware (D-B01).
         * Fuera por no estar documentada su sintaxis: `storage rename|copy` (segundo argumento), `led`, `screen`,
         * `color`, `js`, `crypto`, `webui`, `loader`.
         */
        val WIKI_2026_09: BruceCatalog = BruceCatalog(
            version = "wiki-2026-09-04",
            source = "https://wiki.bruce.computer/controlling-device/serial/",
            commands = listOf(
                // Sistema
                BruceCommand("info", SYSTEM, "info"),
                BruceCommand("free", SYSTEM, "free"),
                BruceCommand("uptime", SYSTEM, "uptime"),
                BruceCommand("date", SYSTEM, "date"),
                BruceCommand(
                    "settings",
                    SYSTEM,
                    "settings",
                    listOf(BruceArg("name", optional = true, hint = "RfModule"), BruceArg("value", optional = true)),
                ),
                BruceCommand("i2c_scan", SYSTEM, "i2c scan"),
                // Energía
                BruceCommand("power", POWER, "power", listOf(BruceArg("action", CHOICE, choices = listOf("off", "reboot", "sleep"))), confirm = true),
                BruceCommand("clock", POWER, "clock"),
                BruceCommand("factory_reset", POWER, "factory_reset", confirm = true),
                // Infrarrojos
                BruceCommand("ir_rx", INFRARED, "ir rx", listOf(seconds())),
                BruceCommand("ir_rx_raw", INFRARED, "ir rx raw", listOf(seconds())),
                BruceCommand(
                    "ir_tx",
                    INFRARED,
                    "ir tx",
                    listOf(BruceArg("protocol", hint = "NEC"), BruceArg("address", HEX), BruceArg("value", HEX)),
                ),
                BruceCommand("ir_tx_file", INFRARED, "ir tx_from_file", listOf(path("file.ir"))),
                // Sub-GHz
                BruceCommand("subghz_rx", SUB_GHZ, "subghz rx", listOf(seconds())),
                BruceCommand("subghz_rx_raw", SUB_GHZ, "subghz rx raw", listOf(seconds())),
                BruceCommand(
                    "subghz_tx",
                    SUB_GHZ,
                    "subghz tx",
                    listOf(
                        BruceArg("value", HEX),
                        BruceArg("frequency_hz", INT, min = 1, hint = "433920000"),
                        BruceArg("te", INT, min = 1),
                        BruceArg("count", INT, min = 1, max = 1000),
                    ),
                ),
                BruceCommand("subghz_tx_file", SUB_GHZ, "subghz tx_from_file", listOf(path("file.sub"))),
                // Almacenamiento
                BruceCommand("storage_list", STORAGE, "storage list", listOf(path("/"))),
                BruceCommand("storage_read", STORAGE, "storage read", listOf(path())),
                BruceCommand("storage_mkdir", STORAGE, "storage mkdir", listOf(path())),
                BruceCommand("storage_remove", STORAGE, "storage remove", listOf(path()), confirm = true),
                BruceCommand("storage_md5", STORAGE, "storage md5", listOf(path())),
                BruceCommand("storage_crc32", STORAGE, "storage crc32", listOf(path())),
                // GPIO
                BruceCommand("gpio_mode", GPIO, "gpio mode", listOf(pin(), BruceArg("mode", CHOICE, choices = listOf("0", "1")))),
                BruceCommand("gpio_set", GPIO, "gpio set", listOf(pin(), BruceArg("level", CHOICE, choices = listOf("0", "1")))),
                BruceCommand("gpio_read", GPIO, "gpio read", listOf(pin())),
                // Sonido
                BruceCommand(
                    "tone",
                    AUDIO,
                    "tone",
                    listOf(BruceArg("frequency_hz", INT, min = 1, max = 20_000), BruceArg("duration_ms", INT, min = 1, max = 60_000)),
                ),
                BruceCommand("say", AUDIO, "say", listOf(BruceArg("text", TEXT))),
                BruceCommand("music_player", AUDIO, "music_player", listOf(path())),
                // Scripts del propio usuario guardados en el dispositivo; la app no incluye ninguno.
                BruceCommand("badusb_file", SCRIPTS, "badusb run_from_file", listOf(path("script.txt"))),
            ),
        )

        val DEFAULT: BruceCatalog = WIKI_2026_09

        private fun seconds() = BruceArg("seconds", INT, optional = true, min = 1, max = 3_600, hint = "10")
        private fun path(hint: String? = null) = BruceArg("path", PATH, hint = hint)
        private fun pin() = BruceArg("pin", INT, min = 0, max = 48)
    }
}
