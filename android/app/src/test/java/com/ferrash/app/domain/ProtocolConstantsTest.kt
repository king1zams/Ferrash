package com.ferrash.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit test dasar untuk aturan validasi protokol & helper format Ferrash Android
 * agar selalu konsisten dengan Ferrash Windows.
 */
class ProtocolConstantsTest {

    @Test
    fun portValidation_matchesWindowsRange() {
        assertTrue(ProtocolConstants.isValidPort(53317))
        assertTrue(ProtocolConstants.isValidPort(1024))
        assertTrue(ProtocolConstants.isValidPort(65535))
        assertFalse(ProtocolConstants.isValidPort(0))
        assertFalse(ProtocolConstants.isValidPort(80))
        assertFalse(ProtocolConstants.isValidPort(1023))
        assertFalse(ProtocolConstants.isValidPort(70000))
    }

    @Test
    fun fileNameValidation_blocksPathTraversalAndWindowsReservedNames() {
        assertFalse(ProtocolConstants.isSafeFileName(""))
        assertFalse(ProtocolConstants.isSafeFileName("../secret.txt"))
        assertFalse(ProtocolConstants.isSafeFileName("..\\secret.txt"))
        assertFalse(ProtocolConstants.isSafeFileName("sub/dir/file.txt"))
        assertFalse(ProtocolConstants.isSafeFileName("CON.txt"))
        assertFalse(ProtocolConstants.isSafeFileName("nul"))
        assertFalse(ProtocolConstants.isSafeFileName("trailing."))
        assertFalse(ProtocolConstants.isSafeFileName("bad\u0000name.txt"))

        assertTrue(ProtocolConstants.isSafeFileName("Laporan_2026.pdf"))
        assertTrue(ProtocolConstants.isSafeFileName("Catatan_日本語.txt"))
    }

    @Test
    fun formattingHelpers_produceExpectedReadableOutput() {
        assertEquals("512 B", ProtocolConstants.formatBytes(512))
        assertEquals("1.0 KB", ProtocolConstants.formatBytes(1024))
        assertEquals("2.5 MB", ProtocolConstants.formatBytes((2.5 * 1024 * 1024).toLong()))
        assertEquals("45s", ProtocolConstants.formatEta(45))
        assertEquals("1m 15s", ProtocolConstants.formatEta(75))
        assertEquals("A4F2-91C8", ProtocolConstants.formatShortFingerprint("a4f291c8d03177"))
        assertEquals("UNVERIFIED", ProtocolConstants.formatShortFingerprint(null))
    }

    @Test
    fun historyFilter_matchesExpectedDirectionsAndStatuses() {
        val sentOk = TransferRecord(
            id = "1",
            fileName = "a.pdf",
            peerName = "PC",
            direction = TransferDirection.SENT,
            timestampLabel = "Now",
            sizeBytes = 100,
            status = TransferStatus.COMPLETED
        )
        val recvFailed = sentOk.copy(
            id = "2",
            direction = TransferDirection.RECEIVED,
            status = TransferStatus.FAILED
        )

        assertTrue(HistoryFilter.ALL.matches(sentOk))
        assertTrue(HistoryFilter.SENT.matches(sentOk))
        assertFalse(HistoryFilter.RECEIVED.matches(sentOk))
        assertTrue(HistoryFilter.FAILED.matches(recvFailed))
        assertFalse(HistoryFilter.FAILED.matches(sentOk))
    }
}
