package dev.hewig.kaisen.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ReleaseTest {
    private fun release(asset: String, prerelease: Boolean = false) = """
        {"html_url": "https://example.com/$asset", "prerelease": $prerelease, "draft": false, "assets": [
            {"name": "$asset", "size": 42, "browser_download_url": "https://example.com/dl/$asset"}
        ]}
    """

    private val releases = listOf(
        release("Kaisen-macOS.zip"),
        release("kaisen-0.2.0-b12-arm64.apk", prerelease = true),
        release("kaisen-0.1.0-b9-arm64.apk"),
        release("kaisen-0.1.1-b10-arm64.apk"),
    ).joinToString(",", "[", "]")

    @Test
    fun picksHighestStableApkBuild() {
        val name = "kaisen-0.1.1-b10-arm64.apk"
        assertEquals(
            Release("0.1.1", 10, "https://example.com/dl/$name", 42, "https://example.com/$name"),
            newestUpdate(releases, installedBuild = 8),
        )
    }

    @Test
    fun ignoresInstalledAndOlderBuilds() {
        assertNull(newestUpdate(releases, installedBuild = 10))
        assertNull(newestUpdate("[]", installedBuild = 1))
    }
}
