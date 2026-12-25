package org.dconn.mesh.platform

expect class PlatformLock() {
    fun <T> withLock(block: () -> T): T
}
