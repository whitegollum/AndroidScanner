// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.ftp

/** Una entrada de un listado FTP. */
data class FtpEntry(
    val name: String,
    val type: Type,
    val size: Long? = null,
    /** Fecha tal como la da el servidor (`MLSD`: `YYYYMMDDHHMMSS`; `LIST`: "Jan 01 12:00"). */
    val modified: String? = null,
    /** Destino de un enlace simbólico, si se conoce. */
    val target: String? = null,
) {
    enum class Type { FILE, DIRECTORY, LINK, OTHER }
}

/** Parsers de listados `MLSD` (RFC 3659) y `LIST` (formatos Unix y DOS habituales). */
object FtpListing {
    private const val MAX_NAME = 1024

    private val UNIX = Regex(
        """^([\-dlbcps])[rwxsStTl\-]{9}[.+@]?\s+\d+\s+(?:\S+\s+){1,2}(\d+)\s+(\w{3}\s+\d{1,2}\s+(?:\d{4}|\d{1,2}:\d{2}))\s(.+)$""",
    )
    private val DOS = Regex("""^(\d{2}-\d{2}-\d{2,4}\s+\d{1,2}:\d{2}(?:[AP]M)?)\s+(<DIR>|\d+)\s+(.+)$""", RegexOption.IGNORE_CASE)

    fun parseMlsd(line: String): FtpEntry? {
        val space = line.indexOf(' ')
        if (space <= 0) return null
        val name = line.substring(space + 1).take(MAX_NAME)
        if (name.isEmpty()) return null
        val facts = line.substring(0, space).split(';').filter { '=' in it }.associate {
            it.substringBefore('=').lowercase() to it.substringAfter('=')
        }
        val rawType = facts["type"]?.lowercase()
        if (rawType == "cdir" || rawType == "pdir") return null
        val type = when {
            rawType == "dir" -> FtpEntry.Type.DIRECTORY
            rawType == "file" -> FtpEntry.Type.FILE
            rawType != null && (rawType.startsWith("os.unix=symlink") || rawType.startsWith("os.unix=slink")) -> FtpEntry.Type.LINK
            else -> FtpEntry.Type.OTHER
        }
        return FtpEntry(name, type, facts["size"]?.toLongOrNull(), facts["modify"])
    }

    fun parseList(line: String): FtpEntry? {
        if (line.startsWith("total ", ignoreCase = true)) return null
        UNIX.find(line)?.let { m ->
            val type = when (m.groupValues[1]) {
                "d" -> FtpEntry.Type.DIRECTORY
                "-" -> FtpEntry.Type.FILE
                "l" -> FtpEntry.Type.LINK
                else -> FtpEntry.Type.OTHER
            }
            var name = m.groupValues[4]
            var target: String? = null
            if (type == FtpEntry.Type.LINK && " -> " in name) {
                target = name.substringAfter(" -> ")
                name = name.substringBefore(" -> ")
            }
            return FtpEntry(name.take(MAX_NAME), type, m.groupValues[2].toLongOrNull(), m.groupValues[3].replace(Regex("\\s+"), " "), target)
        }
        DOS.find(line)?.let { m ->
            val dir = m.groupValues[2].equals("<DIR>", ignoreCase = true)
            return FtpEntry(
                m.groupValues[3].take(MAX_NAME),
                if (dir) FtpEntry.Type.DIRECTORY else FtpEntry.Type.FILE,
                if (dir) null else m.groupValues[2].toLongOrNull(),
                m.groupValues[1].replace(Regex("\\s+"), " "),
            )
        }
        val name = line.trim().take(MAX_NAME)
        return if (name.isEmpty()) null else FtpEntry(name, FtpEntry.Type.OTHER)
    }
}
