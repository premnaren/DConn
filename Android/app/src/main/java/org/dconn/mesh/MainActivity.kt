package org.dconn.mesh

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import org.dconn.mesh.ble.DConnBleMeshManager
import org.dconn.mesh.ui.DConnAppScreen

class MainActivity : ComponentActivity() {
    private lateinit var meshManager: DConnBleMeshManager

    private val blePermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            meshManager.startBle()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        meshManager = DConnBleMeshManager(applicationContext)

        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                DConnAppScreen(
                    meshManager = meshManager,
                    onRequestBlePermissionsAndStart = { requestPermissionsAndStart() }
                )
            }
        }
    }

    private fun requestPermissionsAndStart() {
        val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(
                Manifest.permission.BLUETOOTH,
                Manifest.permission.BLUETOOTH_ADMIN,
                Manifest.permission.ACCESS_FINE_LOCATION
            )
        }
        blePermissionLauncher.launch(perms)
    }

    override fun onDestroy() {
        meshManager.stopBle()
        meshManager.stopLanBridge()
        super.onDestroy()
    }
}
