package com.voidsecurity.app.ui.components

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.FlashOff
import androidx.compose.material.icons.outlined.FlashOn
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import java.nio.ByteBuffer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
fun QrScannerOverlay(
    title: String = "Scan Desktop Drop QR",
    onQrScanned: (String) -> Unit,
    onClose: () -> Unit,
) {
    BackHandler(onBack = onClose)

    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val tokens = LocalVoidTokens.current

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var torchEnabled by remember { mutableStateOf(false) }
    var activeCamera by remember { mutableStateOf<Camera?>(null) }
    var cameraError by remember { mutableStateOf<String?>(null) }
    val scanDelivered = remember { AtomicBoolean(false) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            runCatching {
                permissionLauncher.launch(Manifest.permission.CAMERA)
            }.onFailure { err ->
                cameraError = err.message?.takeIf { it.isNotBlank() } ?: err::class.java.simpleName
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF08070D)),
    ) {
        if (hasCameraPermission && cameraError == null) {
            val previewView = remember(context) {
                runCatching {
                    PreviewView(context).apply {
                        implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                        scaleType = PreviewView.ScaleType.FILL_CENTER
                    }
                }.getOrNull()
            }

            if (previewView == null) {
                LaunchedEffect(Unit) {
                    cameraError = "Unable to initialize camera view."
                }
            } else {
                val reader = remember {
                    MultiFormatReader().apply {
                        setHints(
                            mapOf(
                                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                                DecodeHintType.TRY_HARDER to true,
                            ),
                        )
                    }
                }

                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { previewView },
                )

                DisposableEffect(previewView, lifecycleOwner) {
                    val disposed = AtomicBoolean(false)
                    val analysisExecutor = Executors.newSingleThreadExecutor()
                    var boundProvider: ProcessCameraProvider? = null
                    var boundAnalysis: ImageAnalysis? = null

                    val futureResult = runCatching { ProcessCameraProvider.getInstance(context) }
                    futureResult.onFailure { err ->
                        if (!disposed.get()) {
                            cameraError = err.message?.takeIf { it.isNotBlank() }
                                ?: "Unable to start camera preview (${err::class.java.simpleName})."
                        }
                    }.onSuccess { cameraProviderFuture ->
                        cameraProviderFuture.addListener(
                            {
                                if (disposed.get() || !lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.INITIALIZED)) {
                                    return@addListener
                                }
                                runCatching {
                                    val provider = cameraProviderFuture.get()
                                    val selector = when {
                                        provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA) -> CameraSelector.DEFAULT_BACK_CAMERA
                                        provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA) -> CameraSelector.DEFAULT_FRONT_CAMERA
                                        else -> throw IllegalStateException("No camera found on this device.")
                                    }
                                    val preview = Preview.Builder().build().also {
                                        it.surfaceProvider = previewView.surfaceProvider
                                    }
                                    val analysis = ImageAnalysis.Builder()
                                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                        .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_YUV_420_888)
                                        .build()
                                    analysis.setAnalyzer(analysisExecutor) { imageProxy ->
                                        try {
                                            if (!disposed.get() && !scanDelivered.get()) {
                                                val decoded = decodeQrFrame(imageProxy, reader)
                                                if (decoded != null && scanDelivered.compareAndSet(false, true)) {
                                                    previewView.post {
                                                        if (!disposed.get()) {
                                                            onQrScanned(decoded)
                                                        }
                                                    }
                                                }
                                            }
                                        } catch (_: Throwable) {
                                            // Never crash the app from a single camera frame or decoder error.
                                        } finally {
                                            runCatching { imageProxy.close() }
                                        }
                                    }
                                    provider.unbindAll()
                                    val camera = provider.bindToLifecycle(
                                        lifecycleOwner,
                                        selector,
                                        preview,
                                        analysis,
                                    )
                                    boundProvider = provider
                                    boundAnalysis = analysis
                                    activeCamera = camera
                                }.onFailure { err ->
                                    if (!disposed.get()) {
                                        cameraError = err.message?.takeIf { it.isNotBlank() }
                                            ?: "Unable to start camera preview (${err::class.java.simpleName})."
                                    }
                                }
                            },
                            ContextCompat.getMainExecutor(context),
                        )
                    }

                    onDispose {
                        disposed.set(true)
                        runCatching { boundAnalysis?.clearAnalyzer() }
                        runCatching { boundProvider?.unbindAll() }
                        boundAnalysis = null
                        boundProvider = null
                        activeCamera = null
                        runCatching { analysisExecutor.shutdownNow() }
                    }
                }

                // Viewfinder reticle
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .size(250.dp)
                            .clip(RoundedCornerShape(28.dp))
                            .border(2.dp, VoidColors.CyanHorizon.copy(alpha = 0.85f), RoundedCornerShape(28.dp)),
                    )
                }
            }
        } else {
            Box(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(24.dp))
                        .background(tokens.glassBg)
                        .border(1.dp, tokens.borderStrong, RoundedCornerShape(24.dp))
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Icon(
                        Icons.Outlined.QrCodeScanner,
                        contentDescription = null,
                        tint = VoidColors.VioletSoft,
                        modifier = Modifier.size(40.dp),
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = if (cameraError != null) "Camera unavailable" else "Camera permission needed",
                        style = MaterialTheme.typography.titleMedium,
                        color = VoidColors.ObsidianTextPrimary,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = cameraError ?: "Allow camera access to scan a Void Drop QR code, or close and paste the link manually.",
                        style = MaterialTheme.typography.bodySmall,
                        color = tokens.textSoft,
                    )
                    Spacer(Modifier.height(18.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        OutlinedButton(
                            onClick = onClose,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text("Close")
                        }
                        if (cameraError == null) {
                            Button(
                                onClick = {
                                    runCatching {
                                        permissionLauncher.launch(Manifest.permission.CAMERA)
                                    }.onFailure { err ->
                                        cameraError = err.message?.takeIf { it.isNotBlank() } ?: err::class.java.simpleName
                                    }
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(14.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = VoidColors.VioletCore,
                                    contentColor = Color.White,
                                ),
                            ) {
                                Text("Allow Camera")
                            }
                        }
                    }
                }
            }
        }

        // Floating top bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = onClose,
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(Color(0x9908070D)),
                ) {
                    Icon(Icons.Outlined.Close, contentDescription = "Close scanner", tint = Color.White)
                }
                Spacer(Modifier.width(10.dp))
                Text(
                    title,
                    style = MaterialTheme.typography.titleMedium,
                    color = Color.White,
                )
            }
            if (activeCamera?.cameraInfo?.hasFlashUnit() == true) {
                IconButton(
                    onClick = {
                        val next = !torchEnabled
                        torchEnabled = next
                        runCatching { activeCamera?.cameraControl?.enableTorch(next) }
                    },
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(Color(0x9908070D)),
                ) {
                    Icon(
                        if (torchEnabled) Icons.Outlined.FlashOn else Icons.Outlined.FlashOff,
                        contentDescription = "Toggle flashlight",
                        tint = if (torchEnabled) VoidColors.CyanIce else Color.White,
                    )
                }
            }
        }

        if (hasCameraPermission && cameraError == null) {
            Text(
                text = "Point at the QR code shown in Void Desktop",
                style = MaterialTheme.typography.labelMedium,
                color = Color.White.copy(alpha = 0.85f),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 42.dp)
                    .clip(RoundedCornerShape(50))
                    .background(Color(0xAA08070D))
                    .padding(horizontal = 18.dp, vertical = 10.dp),
            )
        }
    }
}

internal fun extractYPlaneLuminance(
    buffer: ByteBuffer,
    width: Int,
    height: Int,
    rowStride: Int,
    pixelStride: Int,
): ByteArray? {
    if (width <= 0 || height <= 0 || rowStride < width || pixelStride <= 0) return null
    val src = buffer.duplicate()
    src.rewind()
    val limit = src.remaining()
    val out = ByteArray(width * height)
    if (pixelStride == 1 && rowStride == width) {
        if (limit < out.size) return null
        src.get(out, 0, out.size)
        return out
    }
    val lastRowStart = (height - 1).toLong() * rowStride.toLong()
    val lastRowEnd = lastRowStart + (width - 1).toLong() * pixelStride.toLong() + 1L
    if (lastRowEnd > limit.toLong()) return null

    if (pixelStride == 1) {
        for (y in 0 until height) {
            src.position(y * rowStride)
            src.get(out, y * width, width)
        }
    } else {
        for (y in 0 until height) {
            val rowOffset = y * rowStride
            val dstRowOffset = y * width
            for (x in 0 until width) {
                out[dstRowOffset + x] = src.get(rowOffset + x * pixelStride)
            }
        }
    }
    return out
}

internal fun decodeQrLuminance(
    luminance: ByteArray,
    width: Int,
    height: Int,
    reader: MultiFormatReader,
): String? {
    if (width <= 0 || height <= 0 || luminance.size < width * height) return null
    val source = PlanarYUVLuminanceSource(
        luminance,
        width,
        height,
        0,
        0,
        width,
        height,
        false,
    )
    return try {
        try {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
        } catch (_: Throwable) {
            runCatching { reader.reset() }
            reader.decodeWithState(BinaryBitmap(GlobalHistogramBinarizer(source))).text
        }
    } catch (_: Throwable) {
        null
    } finally {
        runCatching { reader.reset() }
    }
}

private fun decodeQrFrame(imageProxy: ImageProxy, reader: MultiFormatReader): String? {
    return try {
        val plane = imageProxy.planes.firstOrNull() ?: return null
        val width = imageProxy.width
        val height = imageProxy.height
        val luminance = extractYPlaneLuminance(
            buffer = plane.buffer,
            width = width,
            height = height,
            rowStride = plane.rowStride,
            pixelStride = plane.pixelStride,
        ) ?: return null
        decodeQrLuminance(luminance, width, height, reader)
    } catch (_: Throwable) {
        null
    }
}
