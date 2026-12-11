// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.ftp

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class FtpListingTest {
    @Test
    fun `listado unix`() {
        val dir = FtpListing.parseList("drwxr-xr-x    2 0        0            4096 Jan 01  2024 pub")!!
        assertEquals(FtpEntry("pub", FtpEntry.Type.DIRECTORY, 4096, "Jan 01 2024"), dir)
        val file = FtpListing.parseList("-rw-r--r-- 1 ftp ftp 1234 Mar 5 12:30 mi fichero.txt")!!
        assertEquals("mi fichero.txt", file.name)
        assertEquals(1234L, file.size)
        // Sin grupo (algunos NAS) y con enlace simbólico.
        val link = FtpListing.parseList("lrwxrwxrwx 1 root 7 Feb 10 09:00 sd -> /mnt/sd")!!
        assertEquals(FtpEntry.Type.LINK, link.type)
        assertEquals("sd", link.name)
        assertEquals("/mnt/sd", link.target)
        assertNull(FtpListing.parseList("total 12"))
    }

    @Test
    fun `listado dos y lineas desconocidas`() {
        assertEquals(FtpEntry("Fotos", FtpEntry.Type.DIRECTORY, null, "01-15-24 09:30AM"), FtpListing.parseList("01-15-24  09:30AM       <DIR>          Fotos"))
        assertEquals(2048L, FtpListing.parseList("01-15-24  09:30AM                 2048 a.txt")!!.size)
        assertEquals(FtpEntry.Type.OTHER, FtpListing.parseList("algo raro")!!.type)
    }

    @Test
    fun mlsd() {
        assertEquals(FtpEntry("a b.txt", FtpEntry.Type.FILE, 10, "20250101000000"), FtpListing.parseMlsd("Type=file;Size=10;Modify=20250101000000; a b.txt"))
        assertNull(FtpListing.parseMlsd("type=pdir; .."))
        assertEquals(FtpEntry.Type.LINK, FtpListing.parseMlsd("type=OS.unix=slink:/x; enlace")!!.type)
        assertNull(FtpListing.parseMlsd("sinespacio"))
    }
}
