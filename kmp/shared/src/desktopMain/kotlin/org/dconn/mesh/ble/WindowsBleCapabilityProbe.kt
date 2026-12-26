package org.dconn.mesh.ble

import org.dconn.mesh.platform.BleRadioState
import org.dconn.mesh.storage.WindowsDpapiSecretStore
import java.io.File
import java.util.concurrent.TimeUnit

data class WindowsBridgeLaunchSpec(
    val dotnetExecutable: String,
    val bridgeDllPath: String,
)

object WindowsBleCapabilityProbe {
    private val relativeBridgeCandidates = listOf(
        "windows-ble-host/bin/Release/net8.0-windows10.0.19041.0/windows-ble-host.dll",
        "windows-ble-host/bin/Debug/net8.0-windows10.0.19041.0/windows-ble-host.dll",
        "../windows-ble-host/bin/Release/net8.0-windows10.0.19041.0/windows-ble-host.dll",
        "../windows-ble-host/bin/Debug/net8.0-windows10.0.19041.0/windows-ble-host.dll",
        "kmp/windows-ble-host/bin/Release/net8.0-windows10.0.19041.0/windows-ble-host.dll",
        "kmp/windows-ble-host/bin/Debug/net8.0-windows10.0.19041.0/windows-ble-host.dll",
    )

    fun resolveDotnetExecutable(): String? {
        val envOverride = System.getenv("DOTNET_ROOT")?.let { File(it, "dotnet.exe") }
        val candidates = listOfNotNull(
            envOverride,
            File("C:\\Program Files\\dotnet\\dotnet.exe"),
            System.getenv("LOCALAPPDATA")?.let { File(it, "Microsoft\\dotnet\\dotnet.exe") },
        )
        candidates.firstOrNull { it.isFile }?.let { return it.absolutePath }

        return try {
            val proc = ProcessBuilder("where", "dotnet")
                .redirectErrorStream(true)
                .start()
            val out = proc.inputStream.bufferedReader().readLines().firstOrNull()?.trim()
            if (proc.waitFor(2, TimeUnit.SECONDS) && proc.exitValue() == 0 && !out.isNullOrBlank()) out else null
        } catch (_: Exception) {
            null
        }
    }

    fun resolveBridgeDll(explicitPath: String? = null): File? {
        val overrides = listOfNotNull(
            explicitPath,
            System.getProperty("dconn.ble.host.dll"),
            System.getenv("DCONN_WINDOWS_BLE_HOST"),
        )
        for (path in overrides) {
            val f = File(path)
            if (f.isFile) return f
        }
        return relativeBridgeCandidates.map { File(it) }.firstOrNull { it.isFile }
    }

    fun resolveLaunchSpec(explicitBridgeDll: String? = null): WindowsBridgeLaunchSpec? {
        if (!WindowsDpapiSecretStore.isWindowsHost()) return null
        val dotnet = resolveDotnetExecutable() ?: return null
        val dll = resolveBridgeDll(explicitBridgeDll) ?: return null
        return WindowsBridgeLaunchSpec(dotnet, dll.absolutePath)
    }

    fun probe(explicitBridgeDll: String? = null): WindowsBleCapabilities {
        if (!WindowsDpapiSecretStore.isWindowsHost()) {
            return WindowsBleCapabilities(
                isWindowsHost = false,
                bridgeAvailable = false,
                radioState = BleRadioState.UNSUPPORTED,
                diagnosticMessage = "Not running on Windows",
            )
        }
        val dotnet = resolveDotnetExecutable() ?: return WindowsBleCapabilities(
            isWindowsHost = true,
            bridgeAvailable = false,
            radioState = BleRadioState.UNSUPPORTED,
            diagnosticMessage = ".NET 8 runtime (dotnet.exe) not found",
        )
        val dll = resolveBridgeDll(explicitBridgeDll) ?: return WindowsBleCapabilities(
            isWindowsHost = true,
            bridgeAvailable = false,
            radioState = BleRadioState.UNSUPPORTED,
            diagnosticMessage = "windows-ble-host.dll not built yet",
        )

        return try {
            val process = ProcessBuilder(dotnet, dll.absolutePath, "--probe")
                .redirectErrorStream(false)
                .start()
            val finished = process.waitFor(10, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return WindowsBleCapabilities(
                    isWindowsHost = true,
                    bridgeAvailable = false,
                    radioState = BleRadioState.UNSUPPORTED,
                    diagnosticMessage = "windows-ble-host --probe timed out",
                )
            }
            val stdoutLines = process.inputStream.bufferedReader().readLines()
            val stderrText = process.errorStream.bufferedReader().readText().trim()
            val exitCode = process.exitValue()
            if (exitCode != 0) {
                val blockedByPolicy = stderrText.contains("0x800711C7") ||
                    stderrText.contains("Application Control", ignoreCase = true)
                return WindowsBleCapabilities(
                    isWindowsHost = true,
                    bridgeAvailable = false,
                    radioState = BleRadioState.UNSUPPORTED,
                    diagnosticMessage = if (blockedByPolicy) {
                        "Blocked by Windows Smart App Control (0x800711C7); requires Authenticode signing for local execution"
                    } else {
                        "windows-ble-host exited with code $exitCode: ${stderrText.take(180)}"
                    },
                )
            }
            val parsed = stdoutLines.firstNotNullOfOrNull { line ->
                WindowsBleIpcCodec.parseEvent(line, isWindowsHost = true) as? WindowsBleIpcEvent.Capabilities
            }
            parsed?.capabilities ?: WindowsBleCapabilities(
                isWindowsHost = true,
                bridgeAvailable = false,
                radioState = BleRadioState.UNSUPPORTED,
                diagnosticMessage = "Probe returned unparseable output (exit=$exitCode)",
            )
        } catch (e: Exception) {
            WindowsBleCapabilities(
                isWindowsHost = true,
                bridgeAvailable = false,
                diagnosticMessage = e.message ?: "Probe invocation failed",
            )
        }
    }
}
