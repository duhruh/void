package com.voidsecurity.app

import com.voidsecurity.app.media.ParsedPasswordEntry
import com.voidsecurity.app.media.VaultContentKind
import com.voidsecurity.app.media.VaultPayloadClassifier
import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultPayloadClassifierTest {

    private val stubParser: (String) -> ParsedPasswordEntry = { text ->
        val lines = text.lines()
        ParsedPasswordEntry(
            password = lines.firstOrNull().orEmpty(),
            notes = lines.drop(1).joinToString("\n"),
        )
    }

    private fun hex(s: String): ByteArray {
        val clean = s.replace(" ", "")
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun detectsRawPngImage() {
        val png = hex("89504E470D0A1A0A0000000D49484452")
        val payload = VaultPayloadClassifier.classifyRawBytes("photos/card", png, stubParser)
        assertEquals(VaultContentKind.IMAGE, payload.kind)
        assertEquals("image/png", payload.mimeType)
        assertArrayEquals(png, payload.rawBytes)
        assertFalse(payload.isPassword)
    }

    @Test
    fun detectsRawJpegAndWebpImages() {
        val jpg = hex("FFD8FFE000104A4649460001")
        val webp = "RIFF\u0020\u0000\u0000\u0000WEBP".toByteArray(Charsets.ISO_8859_1)

        val jpgRes = VaultPayloadClassifier.classifyRawBytes("receipt", jpg, stubParser)
        assertEquals(VaultContentKind.IMAGE, jpgRes.kind)
        assertEquals("image/jpeg", jpgRes.mimeType)

        val webpRes = VaultPayloadClassifier.classifyRawBytes("scan", webp, stubParser)
        assertEquals(VaultContentKind.IMAGE, webpRes.kind)
        assertEquals("image/webp", webpRes.mimeType)
    }

    @Test
    fun detectsRawPdfDocument() {
        val pdf = "%PDF-1.7\n1 0 obj\n".toByteArray(Charsets.ISO_8859_1)
        val payload = VaultPayloadClassifier.classifyRawBytes("docs/passport", pdf, stubParser)
        assertEquals(VaultContentKind.PDF, payload.kind)
        assertEquals("application/pdf", payload.mimeType)
        assertArrayEquals(pdf, payload.rawBytes)
    }

    @Test
    fun detectsAudioFormats() {
        val mp3 = "ID3\u0003\u0000\u0000\u0000\u0000\u0000\u0000frame".toByteArray(Charsets.ISO_8859_1)
        val wav = "RIFF\u0024\u0000\u0000\u0000WAVEfmt ".toByteArray(Charsets.ISO_8859_1)
        val flac = "fLaC\u0000\u0000\u0000\u0022".toByteArray(Charsets.ISO_8859_1)
        val ogg = "OggS\u0000\u0002\u0000\u0000\u0000\u0000\u0000\u0000OpusHead".toByteArray(Charsets.ISO_8859_1)

        assertEquals(VaultContentKind.AUDIO, VaultPayloadClassifier.classifyRawBytes("a", mp3, stubParser).kind)
        assertEquals("audio/mpeg", VaultPayloadClassifier.sniffMimeType(mp3))
        assertEquals("audio/wav", VaultPayloadClassifier.sniffMimeType(wav))
        assertEquals("audio/flac", VaultPayloadClassifier.sniffMimeType(flac))
        assertEquals("audio/ogg", VaultPayloadClassifier.sniffMimeType(ogg))
    }

    @Test
    fun detectsVideoFormats() {
        val mp4 = hex("000000186674797069736F6D0000020069736F6D69736F32")
        val webm = hex("1A45DFA3010000000000001F4282847765626D")

        val mp4Res = VaultPayloadClassifier.classifyRawBytes("videos/clip", mp4, stubParser)
        assertEquals(VaultContentKind.VIDEO, mp4Res.kind)
        assertEquals("video/mp4", mp4Res.mimeType)

        val webmRes = VaultPayloadClassifier.classifyRawBytes("videos/demo", webm, stubParser)
        assertEquals(VaultContentKind.VIDEO, webmRes.kind)
        assertEquals("video/webm", webmRes.mimeType)
    }

    @Test
    fun unwrapsGopassBase64PngAndPdf() {
        val png = hex("89504E470D0A1A0A0000000D49484452")
        val b64Png = Base64.getEncoder().encodeToString(png).toByteArray(Charsets.UTF_8)
        val resPng = VaultPayloadClassifier.classifyRawBytes("images/id.png.b64", b64Png, stubParser)
        assertEquals(VaultContentKind.IMAGE, resPng.kind)
        assertEquals("image/png", resPng.mimeType)
        assertEquals("id.png", resPng.filename)
        assertArrayEquals(png, resPng.rawBytes)

        val pdf = "%PDF-1.4\n%test\n".toByteArray(Charsets.ISO_8859_1)
        val voidWrapped = buildString {
            appendLine("[Void Secure File]")
            appendLine("filename: statement.pdf")
            appendLine("mimeType: application/pdf")
            appendLine("Content-Transfer-Encoding: base64")
            appendLine()
            appendLine(Base64.getEncoder().encodeToString(pdf))
        }.toByteArray(Charsets.UTF_8)
        val resPdf = VaultPayloadClassifier.classifyRawBytes("finance/statement", voidWrapped, stubParser)
        assertEquals(VaultContentKind.PDF, resPdf.kind)
        assertEquals("statement.pdf", resPdf.filename)
        assertArrayEquals(pdf, resPdf.rawBytes)
    }

    @Test
    fun classifiesMarkdownAndPlainTextFiles() {
        val md = "# Runbook\n- Step 1\n".toByteArray(Charsets.UTF_8)
        val mdRes = VaultPayloadClassifier.classifyRawBytes("docs/runbook.md", md, stubParser)
        assertEquals(VaultContentKind.MARKDOWN, mdRes.kind)
        assertEquals("text/markdown", mdRes.mimeType)
        assertEquals("# Runbook\n- Step 1\n", mdRes.textContent)
        assertNull(mdRes.rawBytes)

        val jsonBytes = "{\"token\":\"abc\"}".toByteArray(Charsets.UTF_8)
        val jsonRes = VaultPayloadClassifier.classifyRawBytes("configs/app.json", jsonBytes, stubParser)
        assertEquals(VaultContentKind.PLAIN_TEXT, jsonRes.kind)
        assertEquals("application/json", jsonRes.mimeType)

        val txtBytes = "hello world".toByteArray(Charsets.UTF_8)
        val txtRes = VaultPayloadClassifier.classifyRawBytes("notes/scratch.txt", txtBytes, stubParser)
        assertEquals(VaultContentKind.PLAIN_TEXT, txtRes.kind)
    }

    @Test
    fun classifiesUnknownBinaryBytesAsBinaryAndWipesRam() {
        val bin = byteArrayOf(0x01, 0x00, 0x02, 0x00, 0x7F, 0x10)
        val res = VaultPayloadClassifier.classifyRawBytes("blobs/data", bin, stubParser)
        assertEquals(VaultContentKind.BINARY, res.kind)
        assertNotNull(res.rawBytes)
        res.wipe()
        assertTrue(res.rawBytes!!.all { it == 0.toByte() })
    }

    @Test
    fun classifiesStandardPasswordEntry() {
        val raw = "s3cr3t!Pass\nusername: user@example.com\n".toByteArray(Charsets.UTF_8)
        val res = VaultPayloadClassifier.classifyRawBytes("websites/example.com/user", raw, stubParser)
        assertEquals(VaultContentKind.PASSWORD, res.kind)
        assertTrue(res.isPassword)
        assertEquals("s3cr3t!Pass", res.password)
        assertNull(res.rawBytes)
    }
}
