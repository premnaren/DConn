package org.dconn.mesh.platform

object DesktopSystemClock : Clock {
    override fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L
    override fun currentTimeMillis(): Long = System.currentTimeMillis()
}

class DesktopPlatformLogger : PlatformLogger {
    override fun log(level: LogLevel, category: String, message: String) {
        println("[$level][$category] $message")
    }
}

fun platformSummary(): String = "Windows/JVM Desktop Target (KMP shared)"
