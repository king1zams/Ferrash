package com.ferrash.app.navigation

import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.ferrash.app.R
import com.ferrash.app.data.FerrashViewModel
import com.ferrash.app.domain.ProtocolConstants
import com.ferrash.app.settings.lStr
import com.ferrash.app.ui.components.ConnectionDiagnosticsDialog
import com.ferrash.app.ui.components.FerrashAmbientBackground
import com.ferrash.app.ui.components.FerrashDivider
import com.ferrash.app.ui.components.FerrashIcons
import com.ferrash.app.ui.components.FerrashLogoMark
import com.ferrash.app.ui.screens.ActivityScreen
import com.ferrash.app.ui.screens.HistoryScreen
import com.ferrash.app.ui.screens.HomeScreen
import com.ferrash.app.ui.screens.ReceiveScreen
import com.ferrash.app.ui.screens.SendScreen
import com.ferrash.app.ui.screens.SettingsScreen
import com.ferrash.app.ui.theme.FerrashTheme

/** Daftar 6 halaman utama Ferrash Android menggunakan Android string resources. */
enum class FerrashDestination(
    val route: String,
    @StringRes val titleRes: Int,
    val showInBottomBar: Boolean
) {
    HOME("home", R.string.nav_home, true),
    SEND("send", R.string.nav_send, true),
    RECEIVE("receive", R.string.nav_receive, true),
    ACTIVITY("activity", R.string.nav_activity, true),
    HISTORY("history", R.string.nav_history, true),
    SETTINGS("settings", R.string.nav_settings, false);

    fun icon(): ImageVector = when (this) {
        HOME -> FerrashIcons.Home
        SEND -> FerrashIcons.Send
        RECEIVE -> FerrashIcons.Receive
        ACTIVITY -> FerrashIcons.Activity
        HISTORY -> FerrashIcons.History
        SETTINGS -> FerrashIcons.Settings
    }

    companion object {
        val bottomBarDestinations: List<FerrashDestination> =
            entries.filter { it.showInBottomBar }

        fun fromRoute(route: String?): FerrashDestination =
            entries.find { it.route == route } ?: HOME
    }
}

/**
 * Kerangka utama aplikasi Android dengan navigasi ringan dan pemisahan per-screen StateFlow.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FerrashAppScaffold(
    viewModel: FerrashViewModel,
    navController: NavHostController = rememberNavController()
) {
    val colors = FerrashTheme.colors
    val shellState by viewModel.shellState.collectAsStateWithLifecycle()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = FerrashDestination.fromRoute(backStackEntry?.destination?.route)

    var lastBannerMessage by remember { mutableStateOf("") }
    shellState.bannerMessage?.let { lastBannerMessage = it }

    val navigateToTab = remember(navController) {
        { destination: FerrashDestination ->
            navController.navigate(destination.route) {
                popUpTo(navController.graph.findStartDestination().id) {
                    saveState = true
                }
                launchSingleTop = true
                restoreState = true
            }
        }
    }

    FerrashAmbientBackground {
        Scaffold(
            containerColor = Color.Transparent,
            topBar = {
                Column {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = colors.navBarSurface,
                            titleContentColor = colors.primaryText
                        ),
                        navigationIcon = {
                            if (currentDestination == FerrashDestination.SETTINGS) {
                                IconButton(onClick = { navController.popBackStack() }) {
                                    Icon(
                                        imageVector = FerrashIcons.ArrowBack,
                                        contentDescription = lStr(R.string.cd_back),
                                        tint = colors.primaryText,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        },
                        title = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (currentDestination == FerrashDestination.HOME) {
                                    FerrashLogoMark(size = 26.dp)
                                    Spacer(modifier = Modifier.width(10.dp))
                                    Text(
                                        text = ProtocolConstants.APP_NAME,
                                        style = MaterialTheme.typography.headlineSmall,
                                        color = colors.primaryText,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                } else {
                                    Text(
                                        text = lStr(currentDestination.titleRes),
                                        style = MaterialTheme.typography.headlineSmall,
                                        color = colors.primaryText,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        },
                        actions = {
                            if (currentDestination != FerrashDestination.SETTINGS) {
                                IconButton(
                                    onClick = {
                                        navController.navigate(FerrashDestination.SETTINGS.route) {
                                            launchSingleTop = true
                                        }
                                    }
                                ) {
                                    Icon(
                                        imageVector = FerrashIcons.Settings,
                                        contentDescription = lStr(R.string.nav_settings),
                                        tint = colors.secondaryText,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }
                    )
                    FerrashDivider()
                }
            },
            bottomBar = {
                if (currentDestination.showInBottomBar) {
                    Column {
                        FerrashDivider()
                        NavigationBar(
                            containerColor = colors.navBarSurface,
                            tonalElevation = 0.dp
                        ) {
                            FerrashDestination.bottomBarDestinations.forEach { destination ->
                                val selected = currentDestination == destination
                                val title = lStr(destination.titleRes)
                                val badgeCount = when (destination) {
                                    FerrashDestination.RECEIVE -> shellState.incomingRequestCount
                                    FerrashDestination.ACTIVITY -> shellState.activeTransferCount
                                    else -> 0
                                }

                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateToTab(destination) },
                                    icon = {
                                        if (badgeCount > 0) {
                                            BadgedBox(
                                                badge = {
                                                    Badge(
                                                        containerColor = colors.accent,
                                                        contentColor = if (colors.isDark) Color(0xFF0F141E) else Color.White
                                                    ) {
                                                        Text(
                                                            text = badgeCount.toString(),
                                                            maxLines = 1,
                                                            softWrap = false
                                                        )
                                                    }
                                                }
                                            ) {
                                                Icon(
                                                    imageVector = destination.icon(),
                                                    contentDescription = title,
                                                    modifier = Modifier.size(22.dp)
                                                )
                                            }
                                        } else {
                                            Icon(
                                                imageVector = destination.icon(),
                                                contentDescription = title,
                                                modifier = Modifier.size(22.dp)
                                            )
                                        }
                                    },
                                    label = {
                                        Text(
                                            text = title,
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                            softWrap = false,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = colors.accentText,
                                        selectedTextColor = colors.accentText,
                                        indicatorColor = colors.accentSoft,
                                        unselectedIconColor = colors.secondaryText,
                                        unselectedTextColor = colors.secondaryText
                                    )
                                )
                            }
                        }
                    }
                }
            }
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                AnimatedVisibility(
                    visible = shellState.bannerMessage != null,
                    enter = expandVertically(tween(150)) + fadeIn(tween(150)),
                    exit = shrinkVertically(tween(120)) + fadeOut(tween(120))
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 8.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.surface)
                            .border(1.dp, colors.accent.copy(alpha = 0.45f), RoundedCornerShape(10.dp))
                            .padding(start = 12.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = lastBannerMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.primaryText,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        if (shellState.hasDiagnosticError) {
                            TextButton(onClick = { viewModel.openDiagnostics(autoRunIfEmpty = false) }) {
                                Text(
                                    text = lStr(R.string.btn_diagnostics),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.accentText,
                                    maxLines = 1,
                                    softWrap = false
                                )
                            }
                        }
                        IconButton(
                            onClick = viewModel::dismissBanner,
                            modifier = Modifier.size(32.dp)
                        ) {
                            Icon(
                                imageVector = FerrashIcons.Close,
                                contentDescription = lStr(R.string.cd_dismiss_notice),
                                tint = colors.secondaryText,
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }

                NavHost(
                    navController = navController,
                    startDestination = FerrashDestination.HOME.route,
                    enterTransition = { fadeIn(animationSpec = tween(140)) },
                    exitTransition = { fadeOut(animationSpec = tween(100)) },
                    modifier = Modifier.weight(1f)
                ) {
                    composable(FerrashDestination.HOME.route) {
                        val uiState by viewModel.homeState.collectAsStateWithLifecycle()
                        HomeScreen(
                            uiState = uiState,
                            onToggleReceiveReady = viewModel::setReceiveReady,
                            onRefreshDiscovery = viewModel::refreshDiscovery,
                            onOpenDiagnostics = { viewModel.openDiagnostics(autoRunIfEmpty = true) },
                            onConnectManualDevice = viewModel::connectManualDevice,
                            onSelectAndSendToDevice = { deviceId ->
                                viewModel.selectTargetDevice(deviceId)
                                navigateToTab(FerrashDestination.SEND)
                            },
                            onCancelTransfer = viewModel::cancelActiveTransfer,
                            onPauseTransfer = viewModel::pauseActiveTransfer,
                            onResumeTransfer = viewModel::resumeInterruptedTransfer,
                            onRetryTransferFromBeginning = viewModel::retryInterruptedFromBeginning,
                            onOpenActivity = { navigateToTab(FerrashDestination.ACTIVITY) },
                            onOpenHistory = { navigateToTab(FerrashDestination.HISTORY) }
                        )
                    }

                    composable(FerrashDestination.SEND.route) {
                        val uiState by viewModel.sendState.collectAsStateWithLifecycle()
                        SendScreen(
                            uiState = uiState,
                            onFilesPicked = viewModel::addSelectedUris,
                            onFolderPicked = viewModel::addSelectedFolderUri,
                            onRemoveFile = viewModel::removeSelectedFile,
                            onClearFiles = viewModel::clearSelectedFiles,
                            onSelectTargetDevice = viewModel::selectTargetDevice,
                            onConnectManualDevice = viewModel::connectManualDevice,
                            onStartSend = {
                                if (viewModel.startRealFileSend()) {
                                    navigateToTab(FerrashDestination.ACTIVITY)
                                }
                            }
                        )
                    }

                    composable(FerrashDestination.RECEIVE.route) {
                        val uiState by viewModel.receiveState.collectAsStateWithLifecycle()
                        ReceiveScreen(
                            uiState = uiState,
                            onToggleReceiveReady = viewModel::setReceiveReady,
                            onConflictResolutionChange = viewModel::updateIncomingConflictResolution,
                            onTrustSenderChange = viewModel::updateIncomingTrustSender,
                            onAcceptRequest = { requestId ->
                                viewModel.acceptIncomingRequest(requestId)
                                navigateToTab(FerrashDestination.ACTIVITY)
                            },
                            onRejectRequest = viewModel::rejectIncomingRequest
                        )
                    }

                    composable(FerrashDestination.ACTIVITY.route) {
                        val uiState by viewModel.activityState.collectAsStateWithLifecycle()
                        ActivityScreen(
                            uiState = uiState,
                            onCancelTransfer = viewModel::cancelActiveTransfer,
                            onPauseTransfer = viewModel::pauseActiveTransfer,
                            onResumeTransfer = viewModel::resumeInterruptedTransfer,
                            onRetryTransferFromBeginning = viewModel::retryInterruptedFromBeginning,
                            onOpenSend = { navigateToTab(FerrashDestination.SEND) }
                        )
                    }

                    composable(FerrashDestination.HISTORY.route) {
                        val uiState by viewModel.historyState.collectAsStateWithLifecycle()
                        HistoryScreen(
                            uiState = uiState,
                            onFilterChange = viewModel::setHistoryFilter,
                            onQueryChange = viewModel::setHistoryQuery,
                            onClearHistory = viewModel::clearHistory
                        )
                    }

                    composable(FerrashDestination.SETTINGS.route) {
                        val uiState by viewModel.settingsState.collectAsStateWithLifecycle()
                        SettingsScreen(
                            uiState = uiState,
                            onRenameDevice = viewModel::updateDeviceName,
                            onLanguageChange = viewModel::updateLanguage,
                            onAutoAcceptToggle = viewModel::setAutoAcceptEnabled,
                            onTrustDevice = viewModel::trustNearbyDevice,
                            onPairWithQrCode = viewModel::pairWithQrCode,
                            onRemoveTrustedDevice = viewModel::removeTrustedDevice,
                            onUpdatePort = viewModel::updatePort,
                            onThemeModeChange = viewModel::updateThemeMode,
                            onDiscoveryToggle = viewModel::setDiscoveryEnabled,
                            onReceiveReadyToggle = viewModel::setReceiveReady,
                            onDefaultConflictChange = viewModel::updateDefaultConflictResolution,
                            onSelectCustomFolder = viewModel::setCustomReceiveFolder,
                            onResetIdentity = viewModel::resetIdentityStorage,
                            onRemoveLegacyPlaintext = viewModel::removeLegacyPlaintextIdentity
                        )
                    }
                }
            }
        }

        if (shellState.showDiagnosticsDialog) {
            ConnectionDiagnosticsDialog(
                lang = shellState.language,
                diagnostic = shellState.lastDiagnostic,
                running = shellState.diagnosticsRunning,
                targetLabel = shellState.diagnosticsTargetLabel,
                onRunDiagnostics = viewModel::runDiagnostics,
                onRetry = viewModel::retryDiagnosticsConnection,
                onDismiss = viewModel::dismissDiagnostics
            )
        }
    }
}
