package com.ferrash.app.transfer

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.view.View
import android.widget.RemoteViews
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.ferrash.app.MainActivity
import com.ferrash.app.R
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Lightweight in-process bridge connecting notification action buttons (Pause / Resume / Cancel)
 * directly to the active [com.ferrash.app.data.FerrashViewModel].
 */
object TransferNotificationBridge {
    @Volatile
    var onPause: ((String) -> Unit)? = null

    @Volatile
    var onResume: ((String) -> Unit)? = null

    @Volatile
    var onCancel: ((String) -> Unit)? = null
}

/**
 * Ultra-minimal, instant Foreground Service notification for Ferrash Android.
 *
 * Key responsiveness improvement:
 * - Calls `startForegroundService()` ONCE when a transfer begins (while app is foreground).
 * - Updates subsequent progress frames **directly via `NotificationManager.notify()`** in-process
 *   (<1 ms, zero Android AMS queue delay), so leaving the app shows the latest notification instantly.
 */
class TransferForegroundService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                isForegroundActive.set(false)
                stopForeground(STOP_FOREGROUND_REMOVE)
                runCatching {
                    getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
                }
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_CMD_PAUSE -> {
                val txId = intent.getStringExtra(EXTRA_TRANSFER_ID).orEmpty()
                if (txId.isNotEmpty()) TransferNotificationBridge.onPause?.invoke(txId)
                return START_NOT_STICKY
            }
            ACTION_CMD_RESUME -> {
                val txId = intent.getStringExtra(EXTRA_TRANSFER_ID).orEmpty()
                if (txId.isNotEmpty()) TransferNotificationBridge.onResume?.invoke(txId)
                return START_NOT_STICKY
            }
            ACTION_CMD_CANCEL -> {
                val txId = intent.getStringExtra(EXTRA_TRANSFER_ID).orEmpty()
                if (txId.isNotEmpty()) TransferNotificationBridge.onCancel?.invoke(txId)
                return START_NOT_STICKY
            }
            ACTION_SHOW_PAUSED -> {
                val payload = parsePayload(intent, isOngoing = false)
                isForegroundActive.set(false)
                ensureChannel(this)
                stopForeground(STOP_FOREGROUND_DETACH)
                runCatching {
                    getSystemService(NotificationManager::class.java)
                        ?.notify(NOTIFICATION_ID, buildNotification(this, payload))
                }
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val payload = parsePayload(intent, isOngoing = true)
                ensureChannel(this)
                val notification = buildNotification(this, payload)
                try {
                    val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
                    } else {
                        0
                    }
                    ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, type)
                    isForegroundActive.set(true)
                } catch (_: SecurityException) {
                    isForegroundActive.set(false)
                    stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        isForegroundActive.set(false)
        super.onDestroy()
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        isForegroundActive.set(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
    }

    private data class NotifPayload(
        val title: String,
        val detail: String,
        val progressPercent: Int,
        val transferId: String,
        val isOngoing: Boolean,
        val canPause: Boolean,
        val canResume: Boolean,
        val canCancel: Boolean,
        val pauseLabel: String,
        val resumeLabel: String,
        val cancelLabel: String
    )

    private fun parsePayload(intent: Intent?, isOngoing: Boolean): NotifPayload {
        val transferId = intent?.getStringExtra(EXTRA_TRANSFER_ID).orEmpty()
        return NotifPayload(
            title = intent?.getStringExtra(EXTRA_TITLE) ?: getString(R.string.notif_default_title),
            detail = intent?.getStringExtra(EXTRA_DETAIL) ?: getString(R.string.notif_default_detail),
            progressPercent = intent?.getIntExtra(EXTRA_PROGRESS, -1) ?: -1,
            transferId = transferId,
            isOngoing = isOngoing,
            canPause = intent?.getBooleanExtra(EXTRA_CAN_PAUSE, false) ?: false,
            canResume = intent?.getBooleanExtra(EXTRA_CAN_RESUME, false) ?: false,
            canCancel = intent?.getBooleanExtra(EXTRA_CAN_CANCEL, transferId.isNotEmpty()) ?: false,
            pauseLabel = intent?.getStringExtra(EXTRA_PAUSE_LABEL) ?: getString(R.string.btn_pause),
            resumeLabel = intent?.getStringExtra(EXTRA_RESUME_LABEL) ?: getString(R.string.btn_resume_transfer),
            cancelLabel = intent?.getStringExtra(EXTRA_CANCEL_LABEL) ?: getString(R.string.btn_cancel)
        )
    }

    companion object {
        private const val CHANNEL_ID = "ferrash_transfer_minimal_v3"
        private const val NOTIFICATION_ID = 53317
        private const val ACTION_UPDATE = "com.ferrash.app.action.TRANSFER_UPDATE"
        private const val ACTION_SHOW_PAUSED = "com.ferrash.app.action.TRANSFER_SHOW_PAUSED"
        private const val ACTION_STOP = "com.ferrash.app.action.TRANSFER_STOP"
        private const val ACTION_CMD_PAUSE = "com.ferrash.app.action.CMD_PAUSE"
        private const val ACTION_CMD_RESUME = "com.ferrash.app.action.CMD_RESUME"
        private const val ACTION_CMD_CANCEL = "com.ferrash.app.action.CMD_CANCEL"

        private const val EXTRA_TITLE = "title"
        private const val EXTRA_DETAIL = "detail"
        private const val EXTRA_PROGRESS = "progress"
        private const val EXTRA_TRANSFER_ID = "transfer_id"
        private const val EXTRA_CAN_PAUSE = "can_pause"
        private const val EXTRA_CAN_RESUME = "can_resume"
        private const val EXTRA_CAN_CANCEL = "can_cancel"
        private const val EXTRA_PAUSE_LABEL = "pause_label"
        private const val EXTRA_RESUME_LABEL = "resume_label"
        private const val EXTRA_CANCEL_LABEL = "cancel_label"

        private const val REQ_PAUSE = 101
        private const val REQ_RESUME = 102
        private const val REQ_CANCEL = 103
        private const val MIN_UPDATE_INTERVAL_MS = 350L

        private val lastEmitMs = AtomicLong(0L)
        private val isForegroundActive = AtomicBoolean(false)

        private fun ensureChannel(context: Context) {
            val manager = context.getSystemService(NotificationManager::class.java) ?: return
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.notif_channel_name),
                    NotificationManager.IMPORTANCE_DEFAULT
                ).apply {
                    description = context.getString(R.string.notif_channel_desc)
                    setShowBadge(false)
                    setSound(null, null)
                    enableVibration(false)
                    enableLights(false)
                }
                manager.createNotificationChannel(channel)
            }
        }

        private fun actionPendingIntent(
            context: Context,
            action: String,
            transferId: String,
            requestCode: Int
        ): PendingIntent {
            val cmdIntent = Intent(context, TransferForegroundService::class.java).apply {
                this.action = action
                putExtra(EXTRA_TRANSFER_ID, transferId)
            }
            return PendingIntent.getService(
                context,
                requestCode,
                cmdIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        }

        private fun buildNotification(context: Context, p: NotifPayload): Notification {
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                0,
                openIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val determinate = p.progressPercent in 0..100
            val percentText = if (determinate) "${p.progressPercent}%" else "..."

            val compactView = RemoteViews(context.packageName, R.layout.notif_transfer_compact).apply {
                setTextViewText(R.id.notif_compact_title, p.title)
                setTextViewText(R.id.notif_compact_percent, percentText)
                setTextViewText(R.id.notif_compact_detail, p.detail)
                setProgressBar(
                    R.id.notif_compact_progress,
                    100,
                    if (determinate) p.progressPercent else 0,
                    !determinate
                )
            }

            val expandedView = RemoteViews(context.packageName, R.layout.notif_transfer_expanded).apply {
                setTextViewText(R.id.notif_exp_title, p.title)
                setTextViewText(R.id.notif_exp_percent, percentText)
                setTextViewText(R.id.notif_exp_metrics, p.detail)
                setProgressBar(
                    R.id.notif_exp_progress,
                    100,
                    if (determinate) p.progressPercent else 0,
                    !determinate
                )

                val showAnyAction = p.transferId.isNotEmpty() && (p.canPause || p.canResume || p.canCancel)
                setViewVisibility(R.id.notif_exp_actions, if (showAnyAction) View.VISIBLE else View.GONE)

                if (p.transferId.isNotEmpty() && p.canPause) {
                    setViewVisibility(R.id.notif_btn_pause, View.VISIBLE)
                    setTextViewText(R.id.notif_btn_pause, p.pauseLabel)
                    setOnClickPendingIntent(
                        R.id.notif_btn_pause,
                        actionPendingIntent(context, ACTION_CMD_PAUSE, p.transferId, REQ_PAUSE)
                    )
                } else {
                    setViewVisibility(R.id.notif_btn_pause, View.GONE)
                }

                if (p.transferId.isNotEmpty() && p.canResume) {
                    setViewVisibility(R.id.notif_btn_resume, View.VISIBLE)
                    setTextViewText(R.id.notif_btn_resume, p.resumeLabel)
                    setOnClickPendingIntent(
                        R.id.notif_btn_resume,
                        actionPendingIntent(context, ACTION_CMD_RESUME, p.transferId, REQ_RESUME)
                    )
                } else {
                    setViewVisibility(R.id.notif_btn_resume, View.GONE)
                }

                if (p.transferId.isNotEmpty() && p.canCancel) {
                    setViewVisibility(R.id.notif_btn_cancel, View.VISIBLE)
                    setTextViewText(R.id.notif_btn_cancel, p.cancelLabel)
                    setOnClickPendingIntent(
                        R.id.notif_btn_cancel,
                        actionPendingIntent(context, ACTION_CMD_CANCEL, p.transferId, REQ_CANCEL)
                    )
                } else {
                    setViewVisibility(R.id.notif_btn_cancel, View.GONE)
                }
            }

            val accentColor = ContextCompat.getColor(context, R.color.ferrash_notif_accent)
            return NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notif_ferrash)
                .setColor(accentColor)
                .setStyle(NotificationCompat.DecoratedCustomViewStyle())
                .setCustomContentView(compactView)
                .setCustomBigContentView(expandedView)
                .setOngoing(p.isOngoing)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setCategory(NotificationCompat.CATEGORY_PROGRESS)
                .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setContentIntent(pendingIntent)
                .build()
        }

        fun updateProgress(
            context: Context,
            title: String,
            detail: String,
            progressPercent: Int,
            transferId: String = "",
            canPause: Boolean = false,
            canResume: Boolean = false,
            canCancel: Boolean = transferId.isNotEmpty(),
            pauseLabel: String? = null,
            resumeLabel: String? = null,
            cancelLabel: String? = null,
            force: Boolean = false
        ) {
            val now = System.currentTimeMillis()
            val prev = lastEmitMs.get()
            val isEdge = force || progressPercent <= 0 || progressPercent >= 100
            if (!isEdge && (now - prev) < MIN_UPDATE_INTERVAL_MS) {
                return
            }
            lastEmitMs.set(now)

            val appCtx = context.applicationContext
            val payload = NotifPayload(
                title = title,
                detail = detail,
                progressPercent = progressPercent,
                transferId = transferId,
                isOngoing = true,
                canPause = canPause,
                canResume = canResume,
                canCancel = canCancel,
                pauseLabel = pauseLabel ?: appCtx.getString(R.string.btn_pause),
                resumeLabel = resumeLabel ?: appCtx.getString(R.string.btn_resume_transfer),
                cancelLabel = cancelLabel ?: appCtx.getString(R.string.btn_cancel)
            )

            ensureChannel(appCtx)
            // Fast path: post directly via NotificationManager (sub-millisecond, zero AMS queue lag!).
            runCatching {
                appCtx.getSystemService(NotificationManager::class.java)
                    ?.notify(NOTIFICATION_ID, buildNotification(appCtx, payload))
            }

            // Ensure FGS is promoted once while transfer runs so Android won't kill the socket in background.
            if (!isForegroundActive.get() || force) {
                runCatching {
                    val intent = Intent(appCtx, TransferForegroundService::class.java).apply {
                        action = ACTION_UPDATE
                        putExtra(EXTRA_TITLE, title)
                        putExtra(EXTRA_DETAIL, detail)
                        putExtra(EXTRA_PROGRESS, progressPercent)
                        putExtra(EXTRA_TRANSFER_ID, transferId)
                        putExtra(EXTRA_CAN_PAUSE, canPause)
                        putExtra(EXTRA_CAN_RESUME, canResume)
                        putExtra(EXTRA_CAN_CANCEL, canCancel)
                        if (pauseLabel != null) putExtra(EXTRA_PAUSE_LABEL, pauseLabel)
                        if (resumeLabel != null) putExtra(EXTRA_RESUME_LABEL, resumeLabel)
                        if (cancelLabel != null) putExtra(EXTRA_CANCEL_LABEL, cancelLabel)
                    }
                    appCtx.startForegroundService(intent)
                }
            }
        }

        fun showPausedOrInterrupted(
            context: Context,
            title: String,
            detail: String,
            progressPercent: Int,
            transferId: String,
            canResume: Boolean,
            resumeLabel: String,
            cancelLabel: String
        ) {
            lastEmitMs.set(0L)
            val appCtx = context.applicationContext
            val payload = NotifPayload(
                title = title,
                detail = detail,
                progressPercent = progressPercent,
                transferId = transferId,
                isOngoing = false,
                canPause = false,
                canResume = canResume,
                canCancel = transferId.isNotEmpty(),
                pauseLabel = appCtx.getString(R.string.btn_pause),
                resumeLabel = resumeLabel,
                cancelLabel = cancelLabel
            )
            ensureChannel(appCtx)
            // Show updated minimal paused/interrupted card immediately.
            runCatching {
                appCtx.getSystemService(NotificationManager::class.java)
                    ?.notify(NOTIFICATION_ID, buildNotification(appCtx, payload))
            }
            if (isForegroundActive.getAndSet(false)) {
                runCatching {
                    val intent = Intent(appCtx, TransferForegroundService::class.java).apply {
                        action = ACTION_SHOW_PAUSED
                        putExtra(EXTRA_TITLE, title)
                        putExtra(EXTRA_DETAIL, detail)
                        putExtra(EXTRA_PROGRESS, progressPercent)
                        putExtra(EXTRA_TRANSFER_ID, transferId)
                        putExtra(EXTRA_CAN_RESUME, canResume)
                        putExtra(EXTRA_RESUME_LABEL, resumeLabel)
                        putExtra(EXTRA_CANCEL_LABEL, cancelLabel)
                    }
                    appCtx.startService(intent)
                }
            }
        }

        fun stop(context: Context) {
            lastEmitMs.set(0L)
            val appCtx = context.applicationContext
            runCatching {
                appCtx.getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            }
            if (isForegroundActive.getAndSet(false)) {
                runCatching {
                    val intent = Intent(appCtx, TransferForegroundService::class.java).apply {
                        action = ACTION_STOP
                    }
                    appCtx.startService(intent)
                }
            }
        }
    }
}
