package com.ferrash.app.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Set ikon vektor stroke ringan khas Ferrash (menggantikan dependency `material-icons-extended`
 * yang membengkakkan APK debug hingga >55 MB). Seluruh ikon di-cache via `lazy` sehingga hanya
 * dibangun sekali dan 100% selaras dengan gaya garis seragam pada Ferrash Windows.
 */
object FerrashIcons {
    private val strokeColor = SolidColor(Color.Black)

    private fun strokeIcon(name: String, block: PathBuilder.() -> Unit): ImageVector {
        return ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).apply {
            path(
                stroke = strokeColor,
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
                pathBuilder = block
            )
        }.build()
    }

    val Home: ImageVector by lazy {
        strokeIcon("FerrashHome") {
            moveTo(3f, 10.5f); lineTo(12f, 3.5f); lineTo(21f, 10.5f)
            moveTo(5.5f, 9.5f); lineTo(5.5f, 20f); lineTo(18.5f, 20f); lineTo(18.5f, 9.5f)
            moveTo(9.5f, 20f); lineTo(9.5f, 14f); lineTo(14.5f, 14f); lineTo(14.5f, 20f)
        }
    }

    val Send: ImageVector by lazy {
        strokeIcon("FerrashSend") {
            moveTo(4f, 19.5f); lineTo(20f, 4.5f)
            moveTo(11f, 4.5f); lineTo(20f, 4.5f); lineTo(20f, 13.5f)
        }
    }

    val Receive: ImageVector by lazy {
        strokeIcon("FerrashReceive") {
            moveTo(12f, 4f); lineTo(12f, 15.5f)
            moveTo(7.5f, 11.5f); lineTo(12f, 16f); lineTo(16.5f, 11.5f)
            moveTo(4.5f, 19.5f); lineTo(19.5f, 19.5f)
        }
    }

    val Activity: ImageVector by lazy {
        strokeIcon("FerrashActivity") {
            moveTo(8f, 19f); lineTo(8f, 5f)
            moveTo(4.5f, 8.5f); lineTo(8f, 5f); lineTo(11.5f, 8.5f)
            moveTo(16f, 5f); lineTo(16f, 19f)
            moveTo(12.5f, 15.5f); lineTo(16f, 19f); lineTo(19.5f, 15.5f)
        }
    }

    val History: ImageVector by lazy {
        strokeIcon("FerrashHistory") {
            moveTo(12f, 3.5f)
            arcTo(8.5f, 8.5f, 0f, true, true, 3.5f, 12f)
            arcTo(8.5f, 8.5f, 0f, false, true, 12f, 3.5f)
            moveTo(12f, 7.5f); lineTo(12f, 12f); lineTo(15.5f, 14f)
        }
    }

    val Settings: ImageVector by lazy {
        strokeIcon("FerrashSettings") {
            moveTo(4f, 7f); lineTo(20f, 7f)
            moveTo(9f, 5f); lineTo(9f, 9f)
            moveTo(4f, 12f); lineTo(20f, 12f)
            moveTo(15f, 10f); lineTo(15f, 14f)
            moveTo(4f, 17f); lineTo(20f, 17f)
            moveTo(11f, 15f); lineTo(11f, 19f)
        }
    }

    val ArrowBack: ImageVector by lazy {
        strokeIcon("FerrashArrowBack") {
            moveTo(19f, 12f); lineTo(5f, 12f)
            moveTo(11f, 6f); lineTo(5f, 12f); lineTo(11f, 18f)
        }
    }

    val Computer: ImageVector by lazy {
        strokeIcon("FerrashComputer") {
            moveTo(3.5f, 5.5f); lineTo(20.5f, 5.5f); lineTo(20.5f, 16f); lineTo(3.5f, 16f); close()
            moveTo(12f, 16f); lineTo(12f, 19.5f)
            moveTo(8f, 19.5f); lineTo(16f, 19.5f)
        }
    }

    val Smartphone: ImageVector by lazy {
        strokeIcon("FerrashSmartphone") {
            moveTo(7f, 3.5f); lineTo(17f, 3.5f); lineTo(17f, 20.5f); lineTo(7f, 20.5f); close()
            moveTo(11f, 17.5f); lineTo(13f, 17.5f)
        }
    }

    val Devices: ImageVector by lazy {
        strokeIcon("FerrashDevices") {
            moveTo(3.5f, 6f); lineTo(16.5f, 6f); lineTo(16.5f, 15f); lineTo(3.5f, 15f); close()
            moveTo(6.5f, 18.5f); lineTo(13.5f, 18.5f)
            moveTo(15f, 10.5f); lineTo(20.5f, 10.5f); lineTo(20.5f, 19.5f); lineTo(15f, 19.5f); close()
        }
    }

    val AddLink: ImageVector by lazy {
        strokeIcon("FerrashAddLink") {
            moveTo(9.5f, 12f); lineTo(14.5f, 12f)
            moveTo(9f, 8.5f); lineTo(6.5f, 8.5f)
            arcTo(3.5f, 3.5f, 0f, false, false, 6.5f, 15.5f); lineTo(9f, 15.5f)
            moveTo(15f, 8.5f); lineTo(17.5f, 8.5f)
            arcTo(3.5f, 3.5f, 0f, false, true, 17.5f, 15.5f); lineTo(15f, 15.5f)
        }
    }

    val Refresh: ImageVector by lazy {
        strokeIcon("FerrashRefresh") {
            moveTo(19f, 12f)
            arcTo(7f, 7f, 0f, true, true, 17f, 7f)
            moveTo(17.5f, 3.5f); lineTo(17.5f, 7.5f); lineTo(13.5f, 7.5f)
        }
    }

    val Shield: ImageVector by lazy {
        strokeIcon("FerrashShield") {
            moveTo(12f, 3.5f); lineTo(19f, 6.5f); lineTo(19f, 12f)
            curveTo(19f, 16.5f, 15.5f, 19.5f, 12f, 20.8f)
            curveTo(8.5f, 19.5f, 5f, 16.5f, 5f, 12f)
            lineTo(5f, 6.5f); close()
            moveTo(9.2f, 12.2f); lineTo(11.1f, 14.1f); lineTo(15f, 10.2f)
        }
    }

    val Add: ImageVector by lazy {
        strokeIcon("FerrashAdd") {
            moveTo(12f, 5f); lineTo(12f, 19f)
            moveTo(5f, 12f); lineTo(19f, 12f)
        }
    }

    val Close: ImageVector by lazy {
        strokeIcon("FerrashClose") {
            moveTo(6f, 6f); lineTo(18f, 18f)
            moveTo(18f, 6f); lineTo(6f, 18f)
        }
    }

    val Pause: ImageVector by lazy {
        strokeIcon("FerrashPause") {
            moveTo(9f, 5.5f); lineTo(9f, 18.5f)
            moveTo(15f, 5.5f); lineTo(15f, 18.5f)
        }
    }

    val Delete: ImageVector by lazy {
        strokeIcon("FerrashDelete") {
            moveTo(4.5f, 7f); lineTo(19.5f, 7f)
            moveTo(9.5f, 4.5f); lineTo(14.5f, 4.5f)
            moveTo(6.5f, 7f); lineTo(7.5f, 19.5f); lineTo(16.5f, 19.5f); lineTo(17.5f, 7f)
            moveTo(10f, 10.5f); lineTo(10f, 16f)
            moveTo(14f, 10.5f); lineTo(14f, 16f)
        }
    }

    val FileDoc: ImageVector by lazy {
        strokeIcon("FerrashFile") {
            moveTo(6.5f, 3.5f); lineTo(14f, 3.5f); lineTo(18f, 7.5f); lineTo(18f, 20.5f)
            lineTo(6.5f, 20.5f); close()
            moveTo(14f, 3.5f); lineTo(14f, 7.5f); lineTo(18f, 7.5f)
            moveTo(9.5f, 12.5f); lineTo(15f, 12.5f)
            moveTo(9.5f, 16f); lineTo(13.5f, 16f)
        }
    }

    val Folder: ImageVector by lazy {
        strokeIcon("FerrashFolder") {
            moveTo(3.5f, 6f); lineTo(9.5f, 6f); lineTo(11.5f, 8.5f); lineTo(20.5f, 8.5f)
            lineTo(20.5f, 18.5f); lineTo(3.5f, 18.5f); close()
        }
    }

    val Check: ImageVector by lazy {
        strokeIcon("FerrashCheck") {
            moveTo(5f, 12.5f); lineTo(9.8f, 17.2f); lineTo(19f, 7.5f)
        }
    }

    val Warning: ImageVector by lazy {
        strokeIcon("FerrashWarning") {
            moveTo(12f, 4f); lineTo(20.5f, 19f); lineTo(3.5f, 19f); close()
            moveTo(12f, 9.5f); lineTo(12f, 14f)
            moveTo(12f, 16.5f); lineTo(12.01f, 16.5f)
        }
    }

    val Search: ImageVector by lazy {
        strokeIcon("FerrashSearch") {
            moveTo(11f, 4.5f)
            arcTo(6.5f, 6.5f, 0f, true, true, 4.5f, 11f)
            arcTo(6.5f, 6.5f, 0f, false, true, 11f, 4.5f)
            moveTo(16f, 16f); lineTo(20f, 20f)
        }
    }

    val ArrowUp: ImageVector by lazy {
        strokeIcon("FerrashArrowUp") {
            moveTo(12f, 19f); lineTo(12f, 5f)
            moveTo(6.5f, 10.5f); lineTo(12f, 5f); lineTo(17.5f, 10.5f)
        }
    }

    val ArrowDown: ImageVector by lazy {
        strokeIcon("FerrashArrowDown") {
            moveTo(12f, 5f); lineTo(12f, 19f)
            moveTo(6.5f, 13.5f); lineTo(12f, 19f); lineTo(17.5f, 13.5f)
        }
    }
}
