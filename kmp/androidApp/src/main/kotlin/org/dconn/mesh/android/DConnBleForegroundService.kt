package org.dconn.mesh.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.dconn.mesh.ble.AndroidBleTransport
import org.dconn.mesh.messaging.DConnMeshNode
import org.dconn.mesh.messaging.DConnMeshRuntime
import org.dconn.mesh.platform.AndroidPlatformLogger
import org.dconn.mesh.platform.AndroidSystemClock
import org.dconn.mesh.storage.AndroidKeystoreSecretStore
import org.dconn.mesh.storage.InMemoryMessageRepository

/**
 * Lifecycle-aware Android foreground service hosting DConn's [DConnMeshNode], [AndroidBleTransport],
 * and [DConnMeshRuntime] so active BLE advertising, scanning, and GATT relay continue while backgrounded.
 */
class DConnBleForegroundService : Service() {

    companion object {
        const val ACTION_START_MESH = "org.dconn.mesh.android.action.START_MESH"
        const val ACTION_STOP_MESH = "org.dconn.mesh.android.action.STOP_MESH"
        private const val CHANNEL_ID = "dconn_ble_mesh_channel"
        private const val NOTIFICATION_ID = 4101
    }

    inner class LocalBinder : Binder() {
        val runtime: DConnMeshRuntime get() = this@DConnBleForegroundService.meshRuntime
        val messageRepository: InMemoryMessageRepository get() = this@DConnBleForegroundService.repository
        fun startMesh() = startMeshAsync()
        fun stopMesh() = stopMeshAsync()
    }

    private val binder = LocalBinder()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var repository: InMemoryMessageRepository
    private lateinit var meshRuntime: DConnMeshRuntime

    override fun onCreate() {
        super.onCreate()
        val logger = AndroidPlatformLogger()
        val keyStore = AndroidKeystoreSecretStore(applicationContext)
        val meshNode = DConnMeshNode(
            label = "DConn-Android",
            secretStore = keyStore,
            clock = AndroidSystemClock,
        )
        val bleTransport = AndroidBleTransport(
            context = applicationContext,
            clock = AndroidSystemClock,
            logger = logger,
        )
        repository = InMemoryMessageRepository()
        meshRuntime = DConnMeshRuntime(
            meshNode = meshNode,
            transport = bleTransport,
            logger = logger,
            messageRepository = repository,
            scope = serviceScope,
        )
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_MESH -> {
                serviceScope.launch {
                    meshRuntime.stop()
                    ServiceCompat.stopForeground(this@DConnBleForegroundService, ServiceCompat.STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            else -> {
                val serviceType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                } else {
                    0
                }
                ServiceCompat.startForeground(
                    this,
                    NOTIFICATION_ID,
                    buildNotification("DConn BLE privacy mesh active"),
                    serviceType,
                )
                startMeshAsync()
                return START_STICKY
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        serviceScope.launch {
            meshRuntime.stop()
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startMeshAsync() {
        serviceScope.launch { meshRuntime.start() }
    }

    private fun stopMeshAsync() {
        serviceScope.launch { meshRuntime.stop() }
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "DConn BLE Mesh",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Keeps offline privacy-preserving BLE mesh active"
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(statusText: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("DConn Offline Mesh")
            .setContentText(statusText)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }
}
