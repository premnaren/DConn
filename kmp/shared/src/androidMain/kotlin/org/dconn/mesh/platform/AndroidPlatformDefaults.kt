package org.dconn.mesh.platform

object AndroidSystemClock : Clock {
    override fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L
    override fun currentTimeMillis(): Long = System.currentTimeMillis()
}

class AndroidPlatformLogger : PlatformLogger {
    override fun log(level: LogLevel, category: String, message: String) {
        println("[$level][$category] $message")
    }
}

fun platformSummary(): String = "Android Target (KMP shared)"
