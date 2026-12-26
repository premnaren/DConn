package org.dconn.mesh.android

import org.dconn.mesh.DConnSharedInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidAppConfigTest {
    @Test
    fun appMetadataAndGattConstantsMatchSpec() {
        assertEquals("DConn", DConnSharedInfo.APP_NAME)
        assertEquals("org.dconn.mesh", DConnSharedInfo.BUNDLE_ID)
        assertEquals("D8C0AA01-7B2E-4F19-9A3C-5E7D2B8F1001", DConnSharedInfo.BLE_SERVICE_UUID)
        assertTrue(DConnSharedInfo.MIGRATION_PHASE.contains("KMP"))
    }
}
