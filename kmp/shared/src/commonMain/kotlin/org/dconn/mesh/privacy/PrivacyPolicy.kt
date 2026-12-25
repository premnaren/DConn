package org.dconn.mesh.privacy

enum class AnnouncementPrivacyMode {
    ORDINARY,
    RESTRICTED,
}

data class PrivacyPolicySnapshot(
    val announcementMode: AnnouncementPrivacyMode,
    val padNonNoiseFrames: Boolean,
    val randomizeOriginTTL: Boolean,
    val metadataMinimizationEnabled: Boolean,
) {
    companion object {
        val dconnDefault = PrivacyPolicySnapshot(
            announcementMode = AnnouncementPrivacyMode.RESTRICTED,
            padNonNoiseFrames = true,
            randomizeOriginTTL = true,
            metadataMinimizationEnabled = true,
        )
    }
}
