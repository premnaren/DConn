package org.dconn.mesh.ble

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build

data class AndroidBleCapabilities(
    val hasBleHardware: Boolean,
    val hasPeripheralAdvertisingSupport: Boolean,
    val isBluetoothEnabled: Boolean,
    val missingPermissions: List<String>,
    val sdkInt: Int,
) {
    val canScanAndConnect: Boolean
        get() = hasBleHardware && isBluetoothEnabled && missingPermissions.isEmpty()

    val canOperateFullMesh: Boolean
        get() = canScanAndConnect && hasPeripheralAdvertisingSupport
}

object AndroidBleCapabilityChecker {
    fun requiredBlePermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> {
        return if (sdkInt >= Build.VERSION_CODES.S) {
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            )
        } else {
            listOf(
                Manifest.permission.BLUETOOTH,
                Manifest.permission.BLUETOOTH_ADMIN,
                Manifest.permission.ACCESS_FINE_LOCATION,
            )
        }
    }

    fun optionalForegroundNotificationPermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> {
        return if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
            listOf(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            emptyList()
        }
    }

    fun probe(context: Context): AndroidBleCapabilities {
        val sdkInt = Build.VERSION.SDK_INT
        val hasBleHardware = context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = btManager?.adapter
        val enabled = adapter?.isEnabled == true
        val advertisingSupported = enabled && adapter?.bluetoothLeAdvertiser != null &&
            adapter.isMultipleAdvertisementSupported

        val missing = requiredBlePermissions(sdkInt).filter { perm ->
            context.checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED
        }

        return AndroidBleCapabilities(
            hasBleHardware = hasBleHardware,
            hasPeripheralAdvertisingSupport = advertisingSupported,
            isBluetoothEnabled = enabled,
            missingPermissions = missing,
            sdkInt = sdkInt,
        )
    }
}
