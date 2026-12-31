package com.ferrash.app.ui.components

import android.Manifest
import android.content.pm.PackageManager
import android.util.Log
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.ferrash.app.R
import com.ferrash.app.network.PairingPayload
import com.ferrash.app.settings.lStr
import com.ferrash.app.ui.theme.FerrashButtonShape
import com.ferrash.app.ui.theme.FerrashPanelShape
import com.ferrash.app.ui.theme.FerrashTheme
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Dialog pemindai QR Pairing 100% offline & open-source menggunakan CameraX + ZXing.
 * Tidak memakai Google Play Services / ML Kit dan hanya mengaktifkan kamera selama dialog terbuka.
 */
@Composable
fun QrScannerDialog(
    onQrScanned: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = FerrashTheme.colors

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.CAMERA
            ) == PackageManager.PERMISSION_GRANTED
        )
    }
    var cameraError by remember { mutableStateOf(false) }
    var nonFerrashDetected by remember { mutableStateOf(false) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        shape = FerrashPanelShape,
        containerColor = colors.surface,
        title = {
            Text(
                text = lStr(R.string.dlg_qr_scanner_title),
                color = colors.primaryText
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                when {
                    !hasCameraPermission -> {
                        Text(
                            text = lStr(R.string.dlg_qr_scanner_permission_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.secondaryText
                        )
                    }

                    cameraError -> {
                        Text(
                            text = lStr(R.string.dlg_qr_scanner_error),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.error
                        )
                    }

                    else -> {
                        CameraQrPreviewBox(
                            accentColor = colors.accent,
                            onRawQrText = { raw ->
                                if (PairingPayload.parseUri(raw).isSuccess) {
                                    nonFerrashDetected = false
                                    onQrScanned(raw)
                                    true
                                } else {
                                    nonFerrashDetected = true
                                    false
                                }
                            },
                            onError = { cameraError = true }
                        )
                        Text(
                            text = if (nonFerrashDetected) {
                                lStr(R.string.dlg_qr_scanner_not_ferrash)
                            } else {
                                lStr(R.string.dlg_qr_scanner_hint)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (nonFerrashDetected) colors.warning else colors.secondaryText
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (!hasCameraPermission) {
                Button(
                    onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                    shape = FerrashButtonShape
                ) {
                    Text(lStr(R.string.btn_grant_camera))
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                shape = FerrashButtonShape
            ) {
                Text(lStr(R.string.btn_cancel))
            }
        }
    )
}

@Composable
private fun CameraQrPreviewBox(
    accentColor: Color,
    onRawQrText: (String) -> Boolean,
    onError: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }
    val analyzerExecutor = remember { Executors.newSingleThreadExecutor() }
    val scanningActive = remember { AtomicBoolean(true) }
    val reader = remember {
        MultiFormatReader().apply {
            setHints(
                mapOf(
                    DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                    DecodeHintType.TRY_HARDER to true
                )
            )
        }
    }

    var cameraProviderRef by remember { mutableStateOf<ProcessCameraProvider?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            scanningActive.set(false)
            try {
                cameraProviderRef?.unbindAll()
            } catch (_: Exception) {
            }
            analyzerExecutor.shutdown()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .aspectRatio(1f)
            .clip(RoundedCornerShape(14.dp))
            .background(Color.Black),
        contentAlignment = Alignment.Center
    ) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx).apply {
                    scaleType = PreviewView.ScaleType.FILL_CENTER
                }
                val future = ProcessCameraProvider.getInstance(ctx)
                future.addListener({
                    try {
                        val cameraProvider = future.get()
                        cameraProviderRef = cameraProvider

                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val analysis = ImageAnalysis.Builder()
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .build()
                            .also { imageAnalysis ->
                                imageAnalysis.setAnalyzer(analyzerExecutor) { imageProxy ->
                                    if (!scanningActive.get()) {
                                        imageProxy.close()
                                        return@setAnalyzer
                                    }
                                    val decoded = decodeQrFromImageProxy(imageProxy, reader)
                                    imageProxy.close()
                                    if (decoded != null && scanningActive.get()) {
                                        mainExecutor.execute {
                                            if (scanningActive.get() && onRawQrText(decoded)) {
                                                scanningActive.set(false)
                                            }
                                        }
                                    }
                                }
                            }

                        cameraProvider.unbindAll()
                        cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                    } catch (e: Exception) {
                        Log.w("Ferrash", "Failed to bind CameraX QR scanner: ${e.message}", e)
                        mainExecutor.execute { onError() }
                    }
                }, mainExecutor)
                previewView
            }
        )

        // Subtle corner viewfinder overlay
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .padding(28.dp)
        ) {
            val strokePx = 3.dp.toPx()
            val len = size.minDimension * 0.16f
            val w = size.width
            val h = size.height
            val color = accentColor

            // Top-left
            drawLine(color, Offset(0f, 0f), Offset(len, 0f), strokePx, StrokeCap.Round)
            drawLine(color, Offset(0f, 0f), Offset(0f, len), strokePx, StrokeCap.Round)
            // Top-right
            drawLine(color, Offset(w, 0f), Offset(w - len, 0f), strokePx, StrokeCap.Round)
            drawLine(color, Offset(w, 0f), Offset(w, len), strokePx, StrokeCap.Round)
            // Bottom-left
            drawLine(color, Offset(0f, h), Offset(len, h), strokePx, StrokeCap.Round)
            drawLine(color, Offset(0f, h), Offset(0f, h - len), strokePx, StrokeCap.Round)
            // Bottom-right
            drawLine(color, Offset(w, h), Offset(w - len, h), strokePx, StrokeCap.Round)
            drawLine(color, Offset(w, h), Offset(w, h - len), strokePx, StrokeCap.Round)

            // Subtle thin outer border
            drawRect(
                color = Color.White.copy(alpha = 0.2f),
                topLeft = Offset.Zero,
                size = Size(w, h),
                style = Stroke(width = 1.dp.toPx())
            )
        }
    }
}

private fun decodeQrFromImageProxy(
    imageProxy: ImageProxy,
    reader: MultiFormatReader
): String? {
    val plane = imageProxy.planes.firstOrNull() ?: return null
    val width = imageProxy.width
    val height = imageProxy.height
    if (width <= 0 || height <= 0) return null

    val rowStride = plane.rowStride
    val pixelStride = plane.pixelStride
    val buffer = plane.buffer
    buffer.rewind()

    val yBytes = ByteArray(width * height)
    if (pixelStride == 1 && rowStride == width) {
        buffer.get(yBytes, 0, minOf(yBytes.size, buffer.remaining()))
    } else {
        val rowBuffer = ByteArray(rowStride)
        var dest = 0
        for (y in 0 until height) {
            val bytesToRead = minOf(rowStride, buffer.remaining())
            if (bytesToRead <= 0) break
            buffer.get(rowBuffer, 0, bytesToRead)
            if (pixelStride == 1) {
                System.arraycopy(rowBuffer, 0, yBytes, dest, minOf(width, bytesToRead))
            } else {
                for (x in 0 until width) {
                    val idx = x * pixelStride
                    if (idx < bytesToRead) {
                        yBytes[dest + x] = rowBuffer[idx]
                    }
                }
            }
            dest += width
        }
    }

    val source = PlanarYUVLuminanceSource(
        yBytes, width, height, 0, 0, width, height, false
    )
    return try {
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decodeWithState(bitmap).text
    } catch (_: NotFoundException) {
        null
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}
