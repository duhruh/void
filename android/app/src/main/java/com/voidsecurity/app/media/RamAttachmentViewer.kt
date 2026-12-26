package com.voidsecurity.app.media

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color as AndroidColor
import android.graphics.SurfaceTexture
import android.graphics.pdf.PdfRenderer
import android.media.AudioAttributes
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import android.view.Surface
import android.view.TextureView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.InsertDriveFile
import androidx.compose.material.icons.automirrored.outlined.NavigateBefore
import androidx.compose.material.icons.automirrored.outlined.NavigateNext
import androidx.compose.material.icons.automirrored.outlined.VolumeOff
import androidx.compose.material.icons.automirrored.outlined.VolumeUp
import androidx.compose.material.icons.outlined.AudioFile
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.ZoomIn
import androidx.compose.material.icons.outlined.ZoomOut
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import com.voidsecurity.app.ui.components.SafeMarkdownText
import com.voidsecurity.app.ui.components.StatusPill
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts
import java.io.Closeable
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/**
 * In-memory [MediaDataSource] backed directly by a decrypted byte array in RAM.
 * Caller retains ownership of [bytes] and wipes it once playback finishes.
 */
class RamMediaDataSource(private val bytes: ByteArray) : MediaDataSource() {
    @Volatile
    private var closed = false

    override fun getSize(): Long = if (closed) -1L else bytes.size.toLong()

    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (closed) return -1
        if (position < 0 || position >= bytes.size.toLong()) return -1
        val start = position.toInt()
        val available = bytes.size - start
        val toRead = minOf(size, available, buffer.size - offset)
        if (toRead <= 0) return -1
        System.arraycopy(bytes, start, buffer, offset, toRead)
        return toRead
    }

    override fun close() {
        closed = true
    }
}

/**
 * Public-API RAM-backed PDF document using [StorageManager.openProxyFileDescriptor]
 * feeding [PdfRenderer]. Zero plaintext bytes touch internal storage or cache.
 */
class RamPdfDocument private constructor(
    private val handlerThread: HandlerThread,
    private val pfd: ParcelFileDescriptor,
    private val renderer: PdfRenderer,
) : Closeable {

    val pageCount: Int
        get() = renderer.pageCount

    @Synchronized
    fun renderPage(pageIndex: Int, maxWidthPx: Int = 1440): Bitmap? {
        if (pageIndex < 0 || pageIndex >= renderer.pageCount) return null
        return renderer.openPage(pageIndex).use { page ->
            val srcW = page.width.coerceAtLeast(1)
            val srcH = page.height.coerceAtLeast(1)
            val targetW = maxWidthPx.coerceAtLeast(1)
            val scale = targetW.toFloat() / srcW.toFloat()
            val targetH = (srcH * scale).toInt().coerceAtLeast(1)
            val bmp = Bitmap.createBitmap(targetW, targetH, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            canvas.drawColor(AndroidColor.WHITE)
            page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
            bmp
        }
    }

    @Synchronized
    override fun close() {
        runCatching { renderer.close() }
        runCatching { pfd.close() }
        runCatching { handlerThread.quitSafely() }
    }

    companion object {
        fun open(context: Context, pdfBytes: ByteArray): RamPdfDocument? {
            require(pdfBytes.size <= VaultPayloadClassifier.MAX_PAYLOAD_BYTES) {
                "PDF exceeds 50 MiB RAM limit"
            }
            val storageManager = context.getSystemService(Context.STORAGE_SERVICE) as? StorageManager
                ?: return null
            val thread = HandlerThread("void-pdf-ram")
            thread.start()
            val handler = Handler(thread.looper)
            val callback = object : ProxyFileDescriptorCallback() {
                override fun onGetSize(): Long = pdfBytes.size.toLong()

                override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                    if (offset < 0 || offset >= pdfBytes.size.toLong()) return 0
                    val start = offset.toInt()
                    val count = minOf(size, pdfBytes.size - start, data.size)
                    if (count <= 0) return 0
                    System.arraycopy(pdfBytes, start, data, 0, count)
                    return count
                }

                override fun onFsync() = Unit

                override fun onRelease() = Unit

                override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
                    throw ErrnoException("onWrite", OsConstants.EROFS)
                }
            }
            return try {
                val pfd = storageManager.openProxyFileDescriptor(
                    ParcelFileDescriptor.MODE_READ_ONLY,
                    callback,
                    handler,
                )
                val renderer = PdfRenderer(pfd)
                RamPdfDocument(thread, pfd, renderer)
            } catch (_: Exception) {
                thread.quitSafely()
                null
            }
        }
    }
}

/**
 * Decodes images and opens PDFs strictly from volatile RAM without zeroing the caller's buffer.
 * Callers own the [DecryptedVaultPayload] lifecycle and call [DecryptedVaultPayload.wipe].
 */
object RamAttachmentDecoder {

    private const val MAX_ATTACHMENT_BYTES = VaultPayloadClassifier.MAX_PAYLOAD_BYTES

    fun decodeImageInRam(bytes: ByteArray, maxDimensionPx: Int = 2048): Bitmap? {
        require(bytes.size <= MAX_ATTACHMENT_BYTES) { "Attachment exceeds 50 MiB RAM limit" }
        if (bytes.isEmpty()) return null
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, boundsOpts)
        val rawW = boundsOpts.outWidth
        val rawH = boundsOpts.outHeight
        if (rawW <= 0 || rawH <= 0) return null

        var sampleSize = 1
        while ((rawW / sampleSize) > maxDimensionPx || (rawH / sampleSize) > maxDimensionPx) {
            sampleSize *= 2
        }
        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return runCatching {
            BitmapFactory.decodeByteArray(bytes, 0, bytes.size, decodeOpts)
        }.getOrNull()
    }

    fun openPdfInRam(context: Context, pdfBytes: ByteArray): RamPdfDocument? =
        RamPdfDocument.open(context, pdfBytes)
}

@Composable
private fun ViewerHeaderRow(
    filename: String,
    mimeType: String,
    byteSize: Long,
    trailingContent: @Composable () -> Unit = {},
) {
    val tokens = LocalVoidTokens.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = filename,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "$mimeType - ${VaultPayloadClassifier.formatByteSize(byteSize)}",
                    style = MaterialTheme.typography.labelSmall,
                    color = tokens.textFaint,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                StatusPill("RAM only", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
            }
        }
        trailingContent()
    }
}

@Composable
fun RamImageViewerCard(
    payload: DecryptedVaultPayload,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    val bytes = payload.rawBytes
    var bitmap by remember(bytes) { mutableStateOf<Bitmap?>(null) }
    var failed by remember(bytes) { mutableStateOf(false) }
    var zoom by remember(bytes) { mutableFloatStateOf(1f) }
    var offsetX by remember(bytes) { mutableFloatStateOf(0f) }
    var offsetY by remember(bytes) { mutableFloatStateOf(0f) }

    LaunchedEffect(bytes) {
        failed = false
        bitmap = null
        if (bytes == null || bytes.isEmpty()) {
            failed = true
            return@LaunchedEffect
        }
        val decoded = withContext(Dispatchers.Default) {
            RamAttachmentDecoder.decodeImageInRam(bytes, maxDimensionPx = 2048)
        }
        if (decoded == null) {
            failed = true
        } else {
            bitmap = decoded
        }
    }

    DisposableEffect(bitmap) {
        val current = bitmap
        onDispose {
            if (current != null && !current.isRecycled) {
                current.recycle()
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(14.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        ) {
            IconButton(
                onClick = {
                    if (zoom > 1.05f) {
                        zoom = 1f
                        offsetX = 0f
                        offsetY = 0f
                    } else {
                        zoom = 2f
                    }
                },
            ) {
                Icon(
                    if (zoom > 1.05f) Icons.Outlined.ZoomOut else Icons.Outlined.ZoomIn,
                    contentDescription = "Toggle zoom",
                    tint = VoidColors.VioletSoft,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 200.dp, max = 460.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(VoidColors.ObsidianBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(14.dp))
                .pointerInput(bytes) {
                    detectTransformGestures { _, pan, gestureZoom, _ ->
                        val nextZoom = (zoom * gestureZoom).coerceIn(1f, 4f)
                        zoom = nextZoom
                        if (nextZoom > 1f) {
                            offsetX += pan.x
                            offsetY += pan.y
                        } else {
                            offsetX = 0f
                            offsetY = 0f
                        }
                    }
                }
                .clickable {
                    if (zoom > 1.05f) {
                        zoom = 1f
                        offsetX = 0f
                        offsetY = 0f
                    } else {
                        zoom = 2f
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            when {
                failed -> Text(
                    text = "Could not decode this image format in RAM.",
                    style = MaterialTheme.typography.bodySmall,
                    color = VoidColors.AlertRose,
                    modifier = Modifier.padding(16.dp),
                )
                bitmap == null -> CircularProgressIndicator(
                    color = VoidColors.VioletSoft,
                    modifier = Modifier.size(28.dp),
                    strokeWidth = 2.5.dp,
                )
                else -> Image(
                    bitmap = bitmap!!.asImageBitmap(),
                    contentDescription = payload.filename,
                    contentScale = ContentScale.Fit,
                    modifier = Modifier
                        .fillMaxWidth()
                        .graphicsLayer {
                            scaleX = zoom
                            scaleY = zoom
                            translationX = offsetX
                            translationY = offsetY
                        },
                )
            }
        }
    }
}

@Composable
fun RamPdfViewerCard(
    payload: DecryptedVaultPayload,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val tokens = LocalVoidTokens.current
    val bytes = payload.rawBytes
    var doc by remember(bytes) { mutableStateOf<RamPdfDocument?>(null) }
    var pageIndex by remember(bytes) { mutableIntStateOf(0) }
    var pageBitmap by remember(bytes) { mutableStateOf<Bitmap?>(null) }
    var failed by remember(bytes) { mutableStateOf(false) }

    DisposableEffect(bytes) {
        var opened: RamPdfDocument? = null
        if (bytes == null || bytes.isEmpty()) {
            failed = true
        } else {
            opened = RamAttachmentDecoder.openPdfInRam(context, bytes)
            if (opened == null || opened.pageCount <= 0) {
                opened?.close()
                failed = true
            } else {
                doc = opened
                pageIndex = 0
                failed = false
            }
        }
        onDispose {
            val prevBmp = pageBitmap
            pageBitmap = null
            if (prevBmp != null && !prevBmp.isRecycled) prevBmp.recycle()
            opened?.close()
            doc = null
        }
    }

    LaunchedEffect(doc, pageIndex) {
        val currentDoc = doc ?: return@LaunchedEffect
        val rendered = withContext(Dispatchers.Default) {
            runCatching { currentDoc.renderPage(pageIndex, maxWidthPx = 1440) }.getOrNull()
        }
        val old = pageBitmap
        pageBitmap = rendered
        if (old != null && old !== rendered && !old.isRecycled) old.recycle()
        if (rendered == null) failed = true
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(14.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        )
        Spacer(Modifier.height(10.dp))
        val pageCount = doc?.pageCount ?: 0
        if (pageCount > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(VoidColors.ObsidianSurfaceVariant)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                IconButton(
                    enabled = pageIndex > 0,
                    onClick = { pageIndex = (pageIndex - 1).coerceAtLeast(0) },
                ) {
                    Icon(
                        Icons.AutoMirrored.Outlined.NavigateBefore,
                        contentDescription = "Previous page",
                        tint = if (pageIndex > 0) VoidColors.VioletSoft else tokens.textFaint,
                    )
                }
                Text(
                    text = "Page ${pageIndex + 1} of $pageCount",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                IconButton(
                    enabled = pageIndex < pageCount - 1,
                    onClick = { pageIndex = (pageIndex + 1).coerceAtMost(pageCount - 1) },
                ) {
                    Icon(
                        Icons.AutoMirrored.Outlined.NavigateNext,
                        contentDescription = "Next page",
                        tint = if (pageIndex < pageCount - 1) VoidColors.VioletSoft else tokens.textFaint,
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 240.dp, max = 520.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(Color(0xFF1C1926))
                .border(1.dp, tokens.borderHair, RoundedCornerShape(14.dp)),
            contentAlignment = Alignment.Center,
        ) {
            when {
                failed -> Text(
                    text = "Unable to render this PDF in RAM.",
                    style = MaterialTheme.typography.bodySmall,
                    color = VoidColors.AlertRose,
                    modifier = Modifier.padding(16.dp),
                )
                pageBitmap == null -> CircularProgressIndicator(
                    color = VoidColors.VioletSoft,
                    modifier = Modifier.size(28.dp),
                    strokeWidth = 2.5.dp,
                )
                else -> Image(
                    bitmap = pageBitmap!!.asImageBitmap(),
                    contentDescription = "${payload.filename} page ${pageIndex + 1}",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
fun RamAudioPlayerCard(
    payload: DecryptedVaultPayload,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    val bytes = payload.rawBytes
    var player by remember(bytes) { mutableStateOf<MediaPlayer?>(null) }
    var prepared by remember(bytes) { mutableStateOf(false) }
    var isPlaying by remember(bytes) { mutableStateOf(false) }
    var durationMs by remember(bytes) { mutableIntStateOf(0) }
    var positionMs by remember(bytes) { mutableIntStateOf(0) }
    var errorText by remember(bytes) { mutableStateOf<String?>(null) }

    DisposableEffect(bytes) {
        if (bytes == null || bytes.isEmpty()) {
            errorText = "Audio payload is empty."
            return@DisposableEffect onDispose {}
        }
        val dataSource = RamMediaDataSource(bytes)
        val mp = MediaPlayer()
        try {
            mp.setAudioAttributes(
                AudioAttributes.Builder()
                    .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .build(),
            )
            mp.setDataSource(dataSource)
            mp.setOnPreparedListener { ready ->
                prepared = true
                durationMs = ready.duration.coerceAtLeast(0)
                player = ready
            }
            mp.setOnCompletionListener {
                isPlaying = false
                positionMs = durationMs
            }
            mp.setOnErrorListener { _, what, extra ->
                isPlaying = false
                errorText = "Audio playback failed (code $what/$extra). Format may be unsupported."
                true
            }
            mp.prepareAsync()
        } catch (e: Exception) {
            errorText = e.message ?: "Unable to initialize audio player."
            runCatching { mp.release() }
            dataSource.close()
        }
        onDispose {
            runCatching {
                if (mp.isPlaying) mp.stop()
                mp.release()
            }
            dataSource.close()
            player = null
        }
    }

    LaunchedEffect(player, isPlaying) {
        while (isPlaying && player != null) {
            positionMs = runCatching { player?.currentPosition ?: 0 }.getOrDefault(0)
            delay(200L)
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(16.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        )
        Spacer(Modifier.height(14.dp))
        if (errorText != null) {
            Text(errorText!!, style = MaterialTheme.typography.bodySmall, color = VoidColors.AlertRose)
        } else {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(VoidColors.VioletCore.copy(alpha = 0.22f))
                        .border(1.dp, VoidColors.VioletSoft.copy(alpha = 0.5f), CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    if (!prepared) {
                        CircularProgressIndicator(
                            color = VoidColors.VioletSoft,
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.dp,
                        )
                    } else {
                        IconButton(
                            onClick = {
                                val mp = player ?: return@IconButton
                                if (mp.isPlaying) {
                                    mp.pause()
                                    isPlaying = false
                                } else {
                                    mp.start()
                                    isPlaying = true
                                }
                            },
                        ) {
                            Icon(
                                if (isPlaying) Icons.Outlined.Pause else Icons.Outlined.PlayArrow,
                                contentDescription = if (isPlaying) "Pause" else "Play",
                                tint = VoidColors.ObsidianTextPrimary,
                            )
                        }
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    val safeDuration = durationMs.coerceAtLeast(1)
                    Slider(
                        value = positionMs.coerceIn(0, safeDuration).toFloat(),
                        valueRange = 0f..safeDuration.toFloat(),
                        enabled = prepared && durationMs > 0,
                        onValueChange = { next ->
                            positionMs = next.toInt()
                            runCatching { player?.seekTo(positionMs) }
                        },
                        colors = SliderDefaults.colors(
                            thumbColor = VoidColors.VioletSoft,
                            activeTrackColor = VoidColors.VioletCore,
                            inactiveTrackColor = tokens.borderStrong,
                        ),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(formatDurationMs(positionMs), style = MaterialTheme.typography.labelSmall, color = tokens.textSoft, fontFamily = VoidFonts.Mono)
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            Icon(Icons.Outlined.AudioFile, contentDescription = null, tint = tokens.textFaint, modifier = Modifier.size(12.dp))
                            Text(formatDurationMs(durationMs), style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, fontFamily = VoidFonts.Mono)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun RamVideoPlayerCard(
    payload: DecryptedVaultPayload,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    val bytes = payload.rawBytes
    var player by remember(bytes) { mutableStateOf<MediaPlayer?>(null) }
    var activeSurface by remember(bytes) { mutableStateOf<Surface?>(null) }
    var prepared by remember(bytes) { mutableStateOf(false) }
    var isPlaying by remember(bytes) { mutableStateOf(false) }
    var isMuted by remember(bytes) { mutableStateOf(false) }
    var aspectRatio by remember(bytes) { mutableFloatStateOf(16f / 9f) }
    var durationMs by remember(bytes) { mutableIntStateOf(0) }
    var positionMs by remember(bytes) { mutableIntStateOf(0) }
    var errorText by remember(bytes) { mutableStateOf<String?>(null) }

    DisposableEffect(bytes) {
        if (bytes == null || bytes.isEmpty()) {
            errorText = "Video payload is empty."
            return@DisposableEffect onDispose {}
        }
        val dataSource = RamMediaDataSource(bytes)
        val mp = MediaPlayer()
        try {
            mp.setAudioAttributes(
                AudioAttributes.Builder()
                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .build(),
            )
            mp.setDataSource(dataSource)
            activeSurface?.let { mp.setSurface(it) }
            mp.setOnVideoSizeChangedListener { _, width, height ->
                if (width > 0 && height > 0) {
                    aspectRatio = (width.toFloat() / height.toFloat()).coerceIn(0.4f, 3.0f)
                }
            }
            mp.setOnPreparedListener { ready ->
                prepared = true
                durationMs = ready.duration.coerceAtLeast(0)
                player = ready
                if (ready.videoWidth > 0 && ready.videoHeight > 0) {
                    aspectRatio = (ready.videoWidth.toFloat() / ready.videoHeight.toFloat()).coerceIn(0.4f, 3.0f)
                }
            }
            mp.setOnCompletionListener {
                isPlaying = false
                positionMs = durationMs
            }
            mp.setOnErrorListener { _, what, extra ->
                isPlaying = false
                errorText = "Video playback failed (code $what/$extra). Format may be unsupported."
                true
            }
            mp.prepareAsync()
        } catch (e: Exception) {
            errorText = e.message ?: "Unable to initialize video player."
            runCatching { mp.release() }
            dataSource.close()
        }
        onDispose {
            runCatching {
                if (mp.isPlaying) mp.stop()
                mp.setSurface(null)
                mp.release()
            }
            activeSurface?.release()
            activeSurface = null
            dataSource.close()
            player = null
        }
    }

    LaunchedEffect(player, isPlaying) {
        while (isPlaying && player != null) {
            positionMs = runCatching { player?.currentPosition ?: 0 }.getOrDefault(0)
            delay(200L)
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(14.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        )
        Spacer(Modifier.height(12.dp))
        if (errorText != null) {
            Text(errorText!!, style = MaterialTheme.typography.bodySmall, color = VoidColors.AlertRose)
        } else {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .aspectRatio(aspectRatio)
                    .heightIn(max = 420.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color.Black),
                contentAlignment = Alignment.Center,
            ) {
                AndroidView(
                    factory = { ctx ->
                        TextureView(ctx).apply {
                            surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                                override fun onSurfaceTextureAvailable(st: SurfaceTexture, width: Int, height: Int) {
                                    val surf = Surface(st)
                                    activeSurface = surf
                                    runCatching { player?.setSurface(surf) }
                                }

                                override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, width: Int, height: Int) = Unit

                                override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                                    runCatching { player?.setSurface(null) }
                                    activeSurface?.release()
                                    activeSurface = null
                                    return true
                                }

                                override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!prepared) {
                    CircularProgressIndicator(
                        color = VoidColors.VioletSoft,
                        modifier = Modifier.size(28.dp),
                        strokeWidth = 2.5.dp,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                IconButton(
                    enabled = prepared,
                    onClick = {
                        val mp = player ?: return@IconButton
                        if (mp.isPlaying) {
                            mp.pause()
                            isPlaying = false
                        } else {
                            mp.start()
                            isPlaying = true
                        }
                    },
                ) {
                    Icon(
                        if (isPlaying) Icons.Outlined.Pause else Icons.Outlined.PlayArrow,
                        contentDescription = if (isPlaying) "Pause" else "Play",
                        tint = VoidColors.VioletSoft,
                    )
                }
                val safeDuration = durationMs.coerceAtLeast(1)
                Slider(
                    value = positionMs.coerceIn(0, safeDuration).toFloat(),
                    valueRange = 0f..safeDuration.toFloat(),
                    enabled = prepared && durationMs > 0,
                    onValueChange = { next ->
                        positionMs = next.toInt()
                        runCatching { player?.seekTo(positionMs) }
                    },
                    modifier = Modifier.weight(1f),
                    colors = SliderDefaults.colors(
                        thumbColor = VoidColors.VioletSoft,
                        activeTrackColor = VoidColors.VioletCore,
                        inactiveTrackColor = tokens.borderStrong,
                    ),
                )
                IconButton(
                    enabled = prepared,
                    onClick = {
                        val nextMuted = !isMuted
                        isMuted = nextMuted
                        val vol = if (nextMuted) 0f else 1f
                        runCatching { player?.setVolume(vol, vol) }
                    },
                ) {
                    Icon(
                        if (isMuted) Icons.AutoMirrored.Outlined.VolumeOff else Icons.AutoMirrored.Outlined.VolumeUp,
                        contentDescription = if (isMuted) "Unmute" else "Mute",
                        tint = if (isMuted) tokens.textFaint else VoidColors.VioletSoft,
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(formatDurationMs(positionMs), style = MaterialTheme.typography.labelSmall, color = tokens.textSoft, fontFamily = VoidFonts.Mono)
                Text(formatDurationMs(durationMs), style = MaterialTheme.typography.labelSmall, color = tokens.textFaint, fontFamily = VoidFonts.Mono)
            }
        }
    }
}

@Composable
fun PlainTextViewerCard(
    payload: DecryptedVaultPayload,
    onCopy: (label: String, value: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    val text = payload.textContent.orEmpty()
    val canCopy = text.isNotEmpty() && text.toByteArray(Charsets.UTF_8).size <= VaultPayloadClassifier.MAX_TEXT_COPY_BYTES

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(14.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        ) {
            if (canCopy) {
                IconButton(onClick = { onCopy(payload.filename, text) }) {
                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy text", tint = VoidColors.VioletSoft, modifier = Modifier.size(18.dp))
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 120.dp, max = 480.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(VoidColors.ObsidianBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(14.dp))
                .verticalScroll(rememberScrollState())
                .horizontalScroll(rememberScrollState())
                .padding(12.dp),
        ) {
            Text(
                text = text,
                fontFamily = VoidFonts.Mono,
                fontSize = 12.sp,
                lineHeight = 18.sp,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}

@Composable
fun MarkdownFileViewerCard(
    payload: DecryptedVaultPayload,
    onCopy: (label: String, value: String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    val text = payload.textContent.orEmpty()
    val canCopy = text.isNotEmpty() && text.toByteArray(Charsets.UTF_8).size <= VaultPayloadClassifier.MAX_TEXT_COPY_BYTES
    var showRaw by remember(payload) { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(14.dp),
    ) {
        ViewerHeaderRow(
            filename = payload.filename,
            mimeType = payload.mimeType,
            byteSize = payload.byteSize,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(
                            if (!showRaw) VoidColors.VioletCore.copy(alpha = 0.25f) else Color.Transparent,
                        )
                        .clickable { showRaw = false }
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    Text(
                        "Rendered",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = if (!showRaw) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (!showRaw) VoidColors.VioletSoft else tokens.textFaint,
                    )
                }
                Spacer(Modifier.width(4.dp))
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(
                            if (showRaw) VoidColors.VioletCore.copy(alpha = 0.25f) else Color.Transparent,
                        )
                        .clickable { showRaw = true }
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                ) {
                    Text(
                        "Raw",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = if (showRaw) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (showRaw) VoidColors.VioletSoft else tokens.textFaint,
                    )
                }
                if (canCopy) {
                    IconButton(onClick = { onCopy(payload.filename, text) }) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy markdown", tint = VoidColors.VioletSoft, modifier = Modifier.size(18.dp))
                    }
                }
            }
        }
        Spacer(Modifier.height(10.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 120.dp, max = 480.dp)
                .clip(RoundedCornerShape(14.dp))
                .background(VoidColors.ObsidianBg)
                .border(1.dp, tokens.borderHair, RoundedCornerShape(14.dp))
                .verticalScroll(rememberScrollState())
                .padding(14.dp),
        ) {
            if (showRaw) {
                Text(
                    text = text,
                    fontFamily = VoidFonts.Mono,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            } else {
                SafeMarkdownText(markdown = text)
            }
        }
    }
}

@Composable
fun BinaryFileInfoCard(
    payload: DecryptedVaultPayload,
    modifier: Modifier = Modifier,
) {
    val tokens = LocalVoidTokens.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(tokens.glassBg)
            .border(1.dp, tokens.borderHair, RoundedCornerShape(20.dp))
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(
            Icons.AutoMirrored.Outlined.InsertDriveFile,
            contentDescription = null,
            tint = VoidColors.VioletSoft,
            modifier = Modifier.size(40.dp),
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = payload.filename,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = "${payload.mimeType} - ${VaultPayloadClassifier.formatByteSize(payload.byteSize)}",
            style = MaterialTheme.typography.labelMedium,
            color = tokens.textFaint,
        )
        Spacer(Modifier.height(10.dp))
        StatusPill("Decrypted in RAM only", VoidColors.CyanHorizon, VoidColors.CyanHorizon.copy(alpha = 0.14f))
        Spacer(Modifier.height(10.dp))
        Text(
            text = "No inline preview available for this binary file type.",
            style = MaterialTheme.typography.bodySmall,
            color = tokens.textSoft,
        )
    }
}

private fun formatDurationMs(ms: Int): String {
    val totalSec = (ms.coerceAtLeast(0)) / 1000
    val min = totalSec / 60
    val sec = totalSec % 60
    return String.format(Locale.US, "%d:%02d", min, sec)
}
