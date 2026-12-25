package org.dconn.mesh.android

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.dconn.mesh.DConnSharedInfo
import org.dconn.mesh.platform.AndroidSystemClock
import org.dconn.mesh.platform.platformSummary

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "${DConnSharedInfo.APP_NAME} — ${DConnSharedInfo.MIGRATION_PHASE}",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Bold
                        )
                        Text(text = platformSummary())
                        Text(text = "GATT Service: ${DConnSharedInfo.BLE_SERVICE_UUID}")
                        Text(text = "Unix Clock: ${AndroidSystemClock.currentEpochSeconds()}s")
                    }
                }
            }
        }
    }
}
