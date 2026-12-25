package org.dconn.mesh.ble

import android.Manifest
import android.os.Build
import org.dconn.mesh.networking.DConnBLEConstants
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AndroidBleCapabilityTest {
    @Test
    fun requiredPermissionsMatchAndroidSdkLevelsAndIsolatedUuids() {
        assertEquals("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001", AndroidBleTransport.SERVICE_UUID.toString().uppercase())
        assertEquals("D8C0AA02-7B2E-4F19-9A3C-5E7D2B8F1002", AndroidBleTransport.CHARACTERISTIC_UUID.toString().uppercase())
        assertEquals(DConnBLEConstants.SERVICE_UUID_STRING, AndroidBleTransport.SERVICE_UUID.toString().uppercase())

        val android10Perms = AndroidBleCapabilityChecker.requiredBlePermissions(Build.VERSION_CODES.Q)
        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH,
                Manifest.permission.BLUETOOTH_ADMIN,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ),
            android10Perms,
        )

        val android12Perms = AndroidBleCapabilityChecker.requiredBlePermissions(Build.VERSION_CODES.S)
        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.BLUETOOTH_CONNECT,
            ),
            android12Perms,
        )

        assertTrue(AndroidBleCapabilityChecker.optionalForegroundNotificationPermissions(Build.VERSION_CODES.S).isEmpty())
        assertEquals(
            listOf(Manifest.permission.POST_NOTIFICATIONS),
            AndroidBleCapabilityChecker.optionalForegroundNotificationPermissions(Build.VERSION_CODES.TIRAMISU),
        )
    }
}
