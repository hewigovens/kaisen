package dev.hewig.kaisen.update

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

data class Release(
    val version: String,
    val build: Int,
    val apkUrl: String,
    val size: Long,
    val pageUrl: String,
) {
    val label get() = "$version ($build)"
}

@Serializable
private data class GitHubAsset(
    val name: String,
    val size: Long,
    @SerialName("browser_download_url") val url: String,
)

@Serializable
private data class GitHubRelease(
    @SerialName("html_url") val pageUrl: String,
    val prerelease: Boolean = false,
    val assets: List<GitHubAsset> = emptyList(),
)

private val json = Json { ignoreUnknownKeys = true }

/** Name that agents/release.md prescribes; the build number in it is the APK's `versionCode`. */
private val apkName = Regex("""kaisen-(.+)-b(\d+)-arm64\.apk""")

/** Newest stable APK in a GitHub release list, or null when none is newer than [installedBuild]. */
internal fun newestUpdate(releasesJson: String, installedBuild: Int): Release? =
    json.decodeFromString<List<GitHubRelease>>(releasesJson)
        .filterNot { it.prerelease }
        .flatMap { release -> release.assets.mapNotNull { it.toRelease(release.pageUrl) } }
        .filter { it.build > installedBuild }
        .maxByOrNull { it.build }

private fun GitHubAsset.toRelease(pageUrl: String): Release? {
    val (version, build) = apkName.matchEntire(name)?.destructured ?: return null
    return Release(version, build.toIntOrNull() ?: return null, url, size, pageUrl)
}
