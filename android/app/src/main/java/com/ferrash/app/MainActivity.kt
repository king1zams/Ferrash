package com.ferrash.app

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.ferrash.app.data.FerrashViewModel
import com.ferrash.app.navigation.FerrashAppScaffold
import com.ferrash.app.settings.LocalStringsContext
import com.ferrash.app.settings.ThemeMode
import com.ferrash.app.settings.localizedContextFor
import com.ferrash.app.ui.theme.FerrashTheme

/**
 * Entry point utama aplikasi Android Ferrash.
 * Menyiapkan tampilan edge-to-edge, meminta izin notifikasi opsional di Android 13+
 * untuk notifikasi foreground service transfer, dan hanya mengobservasi `themeMode`
 * agar perubahan state layar tidak me-recompose root activity.
 */
class MainActivity : ComponentActivity() {

    private var activeViewModel: FerrashViewModel? = null

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {
            // Opsional: jika ditolak, transfer tetap berjalan normal tanpa crash.
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()

        setContent {
            val viewModel: FerrashViewModel = viewModel()
            activeViewModel = viewModel
            val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
            val language by viewModel.language.collectAsStateWithLifecycle()
            val localizedContext = remember(language) { localizedContextFor(language) }

            val isDark = when (themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
            }

            LaunchedEffect(isDark) {
                val barStyle = if (isDark) {
                    SystemBarStyle.dark(Color.TRANSPARENT)
                } else {
                    SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
                }
                enableEdgeToEdge(
                    statusBarStyle = barStyle,
                    navigationBarStyle = barStyle
                )
            }

            CompositionLocalProvider(LocalStringsContext provides localizedContext) {
                FerrashTheme(themeMode = themeMode) {
                    FerrashAppScaffold(viewModel = viewModel)
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        activeViewModel?.onAppForegroundChanged(true)
    }

    override fun onPause() {
        super.onPause()
        activeViewModel?.flushNotificationOnLeave()
    }

    override fun onStop() {
        super.onStop()
        activeViewModel?.onAppForegroundChanged(false)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
