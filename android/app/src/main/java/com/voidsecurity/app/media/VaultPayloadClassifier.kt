package com.voidsecurity.app.media

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Base64
import java.util.Locale

enum class VaultContentKind(val label: String) {
    PASSWORD("Password"),
    IMAGE("Image"),
    PDF("PDF"),
    AUDIO("Audio"),
    VIDEO("Video"),
    MARKDOWN("Markdown"),
    PLAIN_TEXT("Text"),
    BINARY("Binary File"),
}

data class ParsedPasswordEntry(
    val password: String,
    val metadata: Map<String, String> = emptyMap(),
    val notes: String = "",
    val totpUri: String? = null,
)

/**
 * Typed decrypted payload held strictly in volatile RAM.
 * Call [wipe] on navigation away, entry switch, deletion, or screen lock.
 */
data class DecryptedVaultPayload(
    val kind: VaultContentKind,
    val filename: String,
    val mimeType: String,
    val byteSize: Long,
    val password: String = "",
    val metadata: Map<String, String> = emptyMap(),
    val notes: String = "",
    val totpUri: String? = null,
    val textContent: String? = null,
    val rawBytes: ByteArray? = null,
) {
    val isPassword: Boolean
        get() = kind == VaultContentKind.PASSWORD

    fun wipe() {
        rawBytes?.fill(0)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DecryptedVaultPayload) return false
        return kind == other.kind &&
            filename == other.filename &&
            mimeType == other.mimeType &&
            byteSize == other.byteSize &&
            password == other.password &&
            metadata == other.metadata &&
            notes == other.notes &&
            totpUri == other.totpUri &&
            textContent == other.textContent &&
            (rawBytes?.contentEquals(other.rawBytes) ?: (other.rawBytes == null))
    }

    override fun hashCode(): Int {
        var result = kind.hashCode()
        result = 31 * result + filename.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + byteSize.hashCode()
        result = 31 * result + password.hashCode()
        result = 31 * result + metadata.hashCode()
        result = 31 * result + notes.hashCode()
        result = 31 * result + (totpUri?.hashCode() ?: 0)
        result = 31 * result + (textContent?.hashCode() ?: 0)
        result = 31 * result + (rawBytes?.contentHashCode() ?: 0)
        return result
    }
}

/**
 * Pure Kotlin payload sniffer and classifier mirroring `src/renderer/utils/mimeType.ts`.
 * Classifies decrypted vault bytes into structured passwords, images, PDFs, audio, video,
 * Markdown, plain text, or generic binary files without ever touching disk.
 */
object VaultPayloadClassifier {

    const val MAX_PAYLOAD_BYTES = 50 * 1024 * 1024
    const val MAX_CLIPBOARD_PASSWORD_LEN = 65_536
    const val MAX_TEXT_COPY_BYTES = 256 * 1024

    private val MP4_BRANDS = setOf(
        "isom", "iso2", "mp41", "mp42", "avc1", "mp71",
        "m4v ", "3gp4", "3gp5", "3gp6", "dash", "msnv",
    )

    private val EXTENSION_MIME_MAP = mapOf(
        // Images
        "png" to "image/png",
        "jpg" to "image/jpeg",
        "jpeg" to "image/jpeg",
        "gif" to "image/gif",
        "webp" to "image/webp",
        "avif" to "image/avif",
        "svg" to "image/svg+xml",
        "bmp" to "image/bmp",
        "ico" to "image/x-icon",
        // Videos
        "mp4" to "video/mp4",
        "m4v" to "video/mp4",
        "webm" to "video/webm",
        "ogv" to "video/ogg",
        "mov" to "video/quicktime",
        "mkv" to "video/x-matroska",
        "avi" to "video/x-msvideo",
        // Audio
        "mp3" to "audio/mpeg",
        "wav" to "audio/wav",
        "ogg" to "audio/ogg",
        "oga" to "audio/ogg",
        "opus" to "audio/ogg",
        "m4a" to "audio/mp4",
        "flac" to "audio/flac",
        "aac" to "audio/aac",
        "weba" to "audio/webm",
        // Documents
        "pdf" to "application/pdf",
        "md" to "text/markdown",
        "markdown" to "text/markdown",
        "txt" to "text/plain",
        "log" to "text/plain",
        "json" to "application/json",
        "csv" to "text/csv",
        "xml" to "application/xml",
        "yaml" to "application/yaml",
        "yml" to "application/yaml",
        // Archives / binary
        "zip" to "application/zip",
        "tar" to "application/x-tar",
        "gz" to "application/gzip",
        "tgz" to "application/gzip",
        "7z" to "application/x-7z-compressed",
        "rar" to "application/vnd.rar",
        "dmg" to "application/x-apple-diskimage",
        "exe" to "application/vnd.microsoft.portable-executable",
        "bin" to "application/octet-stream",
    )

    private val TEXT_EXTENSIONS = setOf(
        "txt", "log", "json", "xml", "yaml", "yml", "csv", "tsv", "toml",
        "ini", "conf", "cfg", "sh", "bash", "zsh", "bat", "ps1", "py", "js",
        "mjs", "cjs", "ts", "tsx", "jsx", "kt", "kts", "java", "rs", "go",
        "c", "h", "cpp", "hpp", "cs", "rb", "php", "sql", "css", "scss",
        "html", "htm", "svg", "env", "gitignore", "properties", "gradle",
        "pem", "pub", "asc", "crt", "cer", "csr", "rtf",
    )

    private val MARKDOWN_EXTENSIONS = setOf("md", "markdown")

    private val BINARY_EXTENSIONS = setOf(
        "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "ico",
        "pdf",
        "mp3", "wav", "ogg", "oga", "opus", "m4a", "flac", "aac", "weba",
        "mp4", "m4v", "webm", "mov", "ogv", "mkv", "avi",
        "zip", "tar", "gz", "tgz", "7z", "rar", "dmg", "exe", "bin", "iso", "dll", "so",
    )

    fun extractFilename(path: String): String {
        val raw = path.substringAfterLast('/').substringAfterLast('\\')
        return if (raw.endsWith(".b64", ignoreCase = true) && raw.length > 4) {
            raw.dropLast(4)
        } else {
            raw.ifBlank { "secret" }
        }
    }

    private fun extractExtension(path: String): String {
        val file = extractFilename(path)
        val dot = file.lastIndexOf('.')
        if (dot <= 0 || dot == file.length - 1) return ""
        return file.substring(dot + 1).lowercase(Locale.ROOT)
    }

    fun inferMimeFromFilename(path: String): String? {
        val ext = extractExtension(path)
        if (ext.isEmpty()) return null
        return EXTENSION_MIME_MAP[ext]
    }

    fun inferExpectedKindFromPath(path: String): VaultContentKind {
        val ext = extractExtension(path)
        if (ext.isEmpty()) return VaultContentKind.PASSWORD
        return when {
            ext in MARKDOWN_EXTENSIONS -> VaultContentKind.MARKDOWN
            ext == "pdf" -> VaultContentKind.PDF
            ext == "svg" -> VaultContentKind.PLAIN_TEXT
            ext in TEXT_EXTENSIONS -> VaultContentKind.PLAIN_TEXT
            else -> kindFromMime(EXTENSION_MIME_MAP[ext], ext) ?: VaultContentKind.PASSWORD
        }
    }

    fun sniffMimeType(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null

        // PDF: %PDF-
        if (startsWith(bytes, byteArrayOf(0x25, 0x50, 0x44, 0x46, 0x2D))) {
            return "application/pdf"
        }
        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if (startsWith(bytes, byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A))) {
            return "image/png"
        }
        // JPEG: FF D8 FF
        if (startsWith(bytes, byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()))) {
            return "image/jpeg"
        }
        // GIF: GIF87a / GIF89a
        if (bytes.size >= 6) {
            val gif = asciiAt(bytes, 0, 6)
            if (gif == "GIF87a" || gif == "GIF89a") return "image/gif"
        }
        // RIFF containers: WebP, WAV, AVI
        if (bytes.size >= 12 && asciiAt(bytes, 0, 4) == "RIFF") {
            when (asciiAt(bytes, 8, 4)) {
                "WEBP" -> return "image/webp"
                "WAVE" -> return "audio/wav"
                "AVI " -> return "video/x-msvideo"
            }
        }
        // BMP: 42 4D + reserved 6..9 = 0
        if (bytes.size >= 14 &&
            bytes[0] == 0x42.toByte() &&
            bytes[1] == 0x4D.toByte() &&
            bytes[6] == 0.toByte() &&
            bytes[7] == 0.toByte() &&
            bytes[8] == 0.toByte() &&
            bytes[9] == 0.toByte()
        ) {
            return "image/bmp"
        }
        // ICO: 00 00 01 00
        if (startsWith(bytes, byteArrayOf(0x00, 0x00, 0x01, 0x00))) {
            return "image/x-icon"
        }
        // ISO BMFF: ftyp at offset 4..7
        if (bytes.size >= 12 && asciiAt(bytes, 4, 4) == "ftyp") {
            val boxSize = ((bytes[0].toInt() and 0xFF) shl 24) or
                ((bytes[1].toInt() and 0xFF) shl 16) or
                ((bytes[2].toInt() and 0xFF) shl 8) or
                (bytes[3].toInt() and 0xFF)
            val ftypEnd = if (boxSize >= 12) minOf(bytes.size, boxSize) else bytes.size
            val brands = mutableListOf(asciiAt(bytes, 8, 4).lowercase(Locale.ROOT))
            var offset = 16
            while (offset + 4 <= ftypEnd) {
                brands.add(asciiAt(bytes, offset, 4).lowercase(Locale.ROOT))
                offset += 4
            }
            if (brands.any { it == "avif" || it == "avis" }) return "image/avif"
            if (brands.any { it == "qt  " }) return "video/quicktime"
            if (brands.any { it == "m4a " || it == "m4b " }) return "audio/mp4"
            if (brands.any { it in MP4_BRANDS }) return "video/mp4"
        }
        // EBML: 1A 45 DF A3 (WebM / Matroska)
        if (startsWith(bytes, byteArrayOf(0x1A, 0x45, 0xDF.toByte(), 0xA3.toByte()))) {
            val lower = asciiAt(bytes, 0, minOf(bytes.size, 128)).lowercase(Locale.ROOT)
            if ("webm" in lower) return "video/webm"
            if ("matroska" in lower) return "video/x-matroska"
        }
        // Ogg: OggS
        if (bytes.size >= 4 && asciiAt(bytes, 0, 4) == "OggS") {
            val header = asciiAt(bytes, 0, minOf(bytes.size, 512))
            if (header.contains("\u0080theora") || header.contains("fishead")) return "video/ogg"
            if (header.contains("OpusHead") || header.contains("\u0001vorbis")) return "audio/ogg"
            return "application/ogg"
        }
        // FLAC: fLaC
        if (bytes.size >= 4 && asciiAt(bytes, 0, 4) == "fLaC") {
            return "audio/flac"
        }
        // MP3: ID3 or MPEG frame sync
        if ((bytes.size >= 3 && asciiAt(bytes, 0, 3) == "ID3") ||
            (bytes.size >= 2 && bytes[0] == 0xFF.toByte() &&
                (bytes[1] == 0xFB.toByte() || bytes[1] == 0xF3.toByte() || bytes[1] == 0xF2.toByte()))
        ) {
            return "audio/mpeg"
        }
        // ZIP / Office / JAR
        if (startsWith(bytes, byteArrayOf(0x50, 0x4B, 0x03, 0x04))) {
            return "application/zip"
        }
        // GZIP
        if (bytes.size >= 2 && bytes[0] == 0x1F.toByte() && bytes[1] == 0x8B.toByte()) {
            return "application/gzip"
        }
        return null
    }

    fun isLikelyBinary(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val sampleLen = minOf(bytes.size, 4096)
        var nonPrintable = 0
        for (i in 0 until sampleLen) {
            val b = bytes[i].toInt() and 0xFF
            if (b == 0) return true
            if (b < 32 && b != 9 && b != 10 && b != 13) {
                nonPrintable++
            }
        }
        if (nonPrintable.toDouble() / sampleLen.toDouble() > 0.30) return true
        return !isValidUtf8Prefix(bytes, sampleLen)
    }

    fun formatByteSize(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        return String.format(Locale.US, "%.1f MB", mb)
    }

    fun classifyRawBytes(
        path: String,
        rawBytes: ByteArray,
        passwordParser: (String) -> ParsedPasswordEntry,
        voidNativeEntryType: String? = null,
        declaredMime: String? = null,
    ): DecryptedVaultPayload {
        return classifyInternal(
            path = path,
            rawBytes = rawBytes,
            passwordParser = passwordParser,
            voidNativeEntryType = voidNativeEntryType,
            declaredMime = declaredMime,
            alreadyUnwrappedBase64 = false,
        )
    }

    private fun classifyInternal(
        path: String,
        rawBytes: ByteArray,
        passwordParser: (String) -> ParsedPasswordEntry,
        voidNativeEntryType: String?,
        declaredMime: String?,
        alreadyUnwrappedBase64: Boolean,
    ): DecryptedVaultPayload {
        val filename = extractFilename(path)
        val ext = extractExtension(path)
        val normDeclared = declaredMime
            ?.substringBefore(';')
            ?.trim()
            ?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotBlank() && it != "application/octet-stream" }

        // 1. Direct magic-byte sniff on raw bytes.
        val sniffed = refineSniffedMime(sniffMimeType(rawBytes), normDeclared, ext)
        if (sniffed != null) {
            val kind = kindFromMime(sniffed, ext)
            if (kind != null && kind != VaultContentKind.BINARY) {
                return DecryptedVaultPayload(
                    kind = kind,
                    filename = filename,
                    mimeType = sniffed,
                    byteSize = rawBytes.size.toLong(),
                    rawBytes = rawBytes,
                )
            }
            if (kind == VaultContentKind.BINARY) {
                return DecryptedVaultPayload(
                    kind = VaultContentKind.BINARY,
                    filename = filename,
                    mimeType = sniffed,
                    byteSize = rawBytes.size.toLong(),
                    rawBytes = rawBytes,
                )
            }
        }

        val binary = isLikelyBinary(rawBytes)

        // 2. Check text-wrapped base64 binary payloads (gopass .b64, [Void Secure File], MIME base64).
        if (!binary && !alreadyUnwrappedBase64) {
            val text = String(rawBytes, Charsets.UTF_8)
            val unwrapped = tryUnwrapBase64Envelope(path, text)
            if (unwrapped != null) {
                val innerName = unwrapped.filename ?: filename
                val innerMime = unwrapped.mimeType ?: normDeclared
                return classifyInternal(
                    path = innerName,
                    rawBytes = unwrapped.bytes,
                    passwordParser = passwordParser,
                    voidNativeEntryType = voidNativeEntryType,
                    declaredMime = innerMime,
                    alreadyUnwrappedBase64 = true,
                )
            }
        }

        // 3. Remaining binary bytes without a recognized magic header.
        if (binary) {
            val mime = normDeclared ?: inferMimeFromFilename(path) ?: "application/octet-stream"
            val kind = kindFromMime(mime, ext) ?: VaultContentKind.BINARY
            return DecryptedVaultPayload(
                kind = kind,
                filename = filename,
                mimeType = mime,
                byteSize = rawBytes.size.toLong(),
                rawBytes = rawBytes,
            )
        }

        // 4. Valid UTF-8 text payload.
        val text = String(rawBytes, Charsets.UTF_8)
        if (ext in MARKDOWN_EXTENSIONS) {
            return DecryptedVaultPayload(
                kind = VaultContentKind.MARKDOWN,
                filename = filename,
                mimeType = "text/markdown",
                byteSize = rawBytes.size.toLong(),
                textContent = text,
                rawBytes = null,
            )
        }
        if (ext in TEXT_EXTENSIONS) {
            val mime = normDeclared ?: inferMimeFromFilename(path) ?: "text/plain"
            return DecryptedVaultPayload(
                kind = VaultContentKind.PLAIN_TEXT,
                filename = filename,
                mimeType = mime,
                byteSize = rawBytes.size.toLong(),
                textContent = text,
                rawBytes = null,
            )
        }
        if (voidNativeEntryType == "file" || voidNativeEntryType == "note") {
            val kind = if (ext in MARKDOWN_EXTENSIONS) VaultContentKind.MARKDOWN else VaultContentKind.PLAIN_TEXT
            val mime = if (kind == VaultContentKind.MARKDOWN) "text/markdown" else (normDeclared ?: "text/plain")
            return DecryptedVaultPayload(
                kind = kind,
                filename = filename,
                mimeType = mime,
                byteSize = rawBytes.size.toLong(),
                textContent = text,
                rawBytes = null,
            )
        }

        // 5. Default structured password entry.
        val parsed = passwordParser(text)
        return DecryptedVaultPayload(
            kind = VaultContentKind.PASSWORD,
            filename = filename,
            mimeType = "text/plain",
            byteSize = rawBytes.size.toLong(),
            password = parsed.password,
            metadata = parsed.metadata,
            notes = parsed.notes,
            totpUri = parsed.totpUri,
            rawBytes = null,
        )
    }

    private data class UnwrappedBase64(
        val bytes: ByteArray,
        val filename: String? = null,
        val mimeType: String? = null,
    )

    private fun tryUnwrapBase64Envelope(path: String, text: String): UnwrappedBase64? {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return null

        val isB64Ext = path.endsWith(".b64", ignoreCase = true)
        val hasVoidHeader = trimmed.startsWith("[Void Secure File]")
        val hasBase64TransferHeader = Regex("(?im)^Content-Transfer-Encoding:\\s*base64\\s*$").containsMatchIn(trimmed)

        if (hasVoidHeader || hasBase64TransferHeader) {
            val lines = trimmed.lines()
            var filename: String? = null
            var mimeType: String? = null
            val bodyLines = mutableListOf<String>()
            var inBody = false
            for ((idx, line) in lines.withIndex()) {
                val t = line.trim()
                if (!inBody) {
                    if (idx == 0 && t == "[Void Secure File]") continue
                    if (t.isEmpty()) {
                        inBody = true
                        continue
                    }
                    val colon = t.indexOf(':')
                    if (colon > 0 && !looksLikeBase64Chunk(t)) {
                        val k = t.substring(0, colon).trim().lowercase(Locale.ROOT)
                        val v = t.substring(colon + 1).trim()
                        when (k) {
                            "filename" -> filename = v.ifBlank { null }
                            "mimetype", "content-type" -> mimeType = v.substringBefore(';').trim().ifBlank { null }
                            "content-disposition" -> {
                                val m = Regex("""filename="([^"]+)"""").find(v)
                                if (m != null) filename = m.groupValues[1]
                            }
                        }
                        continue
                    }
                    inBody = true
                }
                if (t.isNotEmpty()) bodyLines.add(t)
            }
            val decoded = decodeBase64Strict(bodyLines.joinToString("")) ?: return null
            if (decoded.isNotEmpty()) {
                return UnwrappedBase64(decoded, filename, mimeType)
            }
        }

        if (isB64Ext) {
            val compact = trimmed.replace(Regex("\\s+"), "")
            val decoded = decodeBase64Strict(compact) ?: return null
            if (decoded.isNotEmpty()) return UnwrappedBase64(decoded)
        }

        // Pure base64 blob (common when files are stored directly in gopass/age without headers)
        val ext = extractExtension(path)
        val compact = trimmed.replace(Regex("\\s+"), "")
        val minLen = if (ext in BINARY_EXTENSIONS) 16 else 64
        if (compact.length >= minLen && looksLikeBase64Blob(compact)) {
            val decoded = decodeBase64Strict(compact) ?: return null
            val sniffed = sniffMimeType(decoded)
            if (sniffed != null && sniffed != "application/octet-stream") {
                return UnwrappedBase64(decoded, mimeType = sniffed)
            }
            if (ext in BINARY_EXTENSIONS && isLikelyBinary(decoded)) {
                return UnwrappedBase64(decoded)
            }
        }
        return null
    }

    private fun looksLikeBase64Chunk(line: String): Boolean {
        if (line.length < 40) return false
        return line.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }
    }

    private fun looksLikeBase64Blob(compact: String): Boolean {
        if (compact.length < 8 || compact.length % 4 != 0) return false
        return compact.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }
    }

    private fun decodeBase64Strict(compact: String): ByteArray? {
        return runCatching { Base64.getDecoder().decode(compact) }.getOrNull()
    }

    private fun refineSniffedMime(sniffed: String?, declared: String?, ext: String): String? {
        if (sniffed == null) return null
        if (sniffed == "video/webm" && (declared == "audio/webm" || ext == "weba")) {
            return "audio/webm"
        }
        if (sniffed == "video/mp4" && (declared == "audio/mp4" || ext == "m4a")) {
            return "audio/mp4"
        }
        if (sniffed == "application/ogg") {
            if (declared == "video/ogg" || ext == "ogv") return "video/ogg"
            return "audio/ogg"
        }
        return sniffed
    }

    private fun kindFromMime(mime: String?, ext: String): VaultContentKind? {
        if (mime == null) return null
        return when {
            mime == "application/pdf" -> VaultContentKind.PDF
            mime == "image/svg+xml" -> VaultContentKind.PLAIN_TEXT
            mime.startsWith("image/") -> VaultContentKind.IMAGE
            mime.startsWith("audio/") -> VaultContentKind.AUDIO
            mime.startsWith("video/") -> VaultContentKind.VIDEO
            mime == "text/markdown" || ext in MARKDOWN_EXTENSIONS -> VaultContentKind.MARKDOWN
            mime.startsWith("text/") || mime == "application/json" || mime == "application/xml" || mime == "application/yaml" -> VaultContentKind.PLAIN_TEXT
            mime.startsWith("application/") -> VaultContentKind.BINARY
            else -> null
        }
    }

    private fun startsWith(bytes: ByteArray, prefix: ByteArray): Boolean {
        if (bytes.size < prefix.size) return false
        for (i in prefix.indices) {
            if (bytes[i] != prefix[i]) return false
        }
        return true
    }

    private fun asciiAt(bytes: ByteArray, offset: Int, len: Int): String {
        if (offset < 0 || offset + len > bytes.size) return ""
        val sb = StringBuilder(len)
        for (i in offset until offset + len) {
            sb.append((bytes[i].toInt() and 0xFF).toChar())
        }
        return sb.toString()
    }

    private fun isValidUtf8Prefix(bytes: ByteArray, maxLen: Int): Boolean {
        // Trim up to 3 trailing bytes if cutting in the middle of a multi-byte UTF-8 sequence.
        var len = minOf(bytes.size, maxLen)
        if (len < bytes.size) {
            var trim = 0
            while (len > 0 && trim < 3 && (bytes[len - 1].toInt() and 0xC0) == 0x80) {
                len--
                trim++
            }
            if (len > 0 && (bytes[len - 1].toInt() and 0xC0) == 0xC0) {
                len--
            }
        }
        if (len <= 0) return true
        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(bytes, 0, len))
            true
        } catch (_: Exception) {
            false
        }
    }
}
