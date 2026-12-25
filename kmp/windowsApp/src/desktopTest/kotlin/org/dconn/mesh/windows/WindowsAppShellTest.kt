package org.dconn.mesh.windows

import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.platform.platformSummary
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class WindowsAppShellTest {
    @Test
    fun windowsShellLinksSharedProtocolConstants() {
        assertEquals("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001", DConnSharedInfo.BLE_SERVICE_UUID)
        assertTrue(platformSummary().contains("Windows"))
    }
}
