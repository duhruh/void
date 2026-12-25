package com.voidsecurity.app.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SharedMemory
import java.io.FileDescriptor
import java.lang.reflect.Method

/**
 * Decodes image (`.png`, `.jpg`, `.webp`) and PDF attachments strictly from volatile RAM.
 * Zero plaintext bytes are ever written to internal storage, cache, or temp directories.
 */
object RamAttachmentDecoder {

    private const val MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024 // 50 MiB cap matching void-native spec

    fun decodeImageInRam(bytes: ByteArray): Bitmap? {
        require(bytes.size <= MAX_ATTACHMENT_BYTES) { "Attachment exceeds 50 MiB RAM limit" }
        return try {
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Render page 0 of an in-memory PDF via Android [SharedMemory] (API 27+) -> [PdfRenderer]
     * without touching disk. Caller must recycle returned [Bitmap].
     */
    fun renderPdfPageInRam(pdfBytes: ByteArray, pageIndex: Int = 0, maxWidthPx: Int = 1440): Bitmap? {
        require(pdfBytes.size <= MAX_ATTACHMENT_BYTES) { "PDF exceeds 50 MiB RAM limit" }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O_MR1) return null

        val sharedMemory = SharedMemory.create("void_pdf_ram", pdfBytes.size)
        return try {
            val buffer = sharedMemory.mapReadWrite()
            buffer.put(pdfBytes)
            SharedMemory.unmap(buffer)

            val getFdMethod: Method = SharedMemory::class.java.getMethod("getFdDup")
            val dupFd = getFdMethod.invoke(sharedMemory) as FileDescriptor
            ParcelFileDescriptor.dup(dupFd).use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    if (pageIndex < 0 || pageIndex >= renderer.pageCount) return null
                    renderer.openPage(pageIndex).use { page ->
                        val scale = maxWidthPx.toFloat() / page.width.coerceAtLeast(1).toFloat()
                        val h = (page.height * scale).toInt().coerceAtLeast(1)
                        val bmp = Bitmap.createBitmap(maxWidthPx, h, Bitmap.Config.ARGB_8888)
                        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                        bmp
                    }
                }
            }
        } catch (_: Exception) {
            null
        } finally {
            sharedMemory.close()
            pdfBytes.fill(0)
        }
    }
}
