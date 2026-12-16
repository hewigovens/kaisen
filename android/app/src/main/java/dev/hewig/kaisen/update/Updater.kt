package dev.hewig.kaisen.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.content.pm.PackageInstaller
import android.net.VpnService
import android.os.Build
import dev.hewig.kaisen.BuildConfig
import dev.hewig.kaisen.vpn.KaisenVpnService
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface UpdateState {
    val release: Release? get() = null

    data object Idle : UpdateState
    data object Checking : UpdateState
    data object UpToDate : UpdateState
    data class CheckFailed(val message: String) : UpdateState
    data class Available(override val release: Release, val error: String? = null) : UpdateState
    data class Downloading(override val release: Release, val progress: Float = 0f) : UpdateState

    /** [dialog] asks the user to approve the update, when Android wants that. */
    data class Installing(
        override val release: Release,
        val sessionId: Int,
        val dialog: Intent? = null,
        val dialogShown: Boolean = false,
    ) : UpdateState
}

/**
 * Updates the sideloaded APK from GitHub Releases. Android only replaces the app with an APK
 * signed by the same key, and that check is what authenticates a download.
 *
 * State changes hands only on the main thread, so a cancelled attempt can never be committed.
 */
object Updater {
    private const val RELEASES_URL = "https://api.github.com/repos/hewigovens/kaisen/releases?per_page=10"
    private const val CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000L
    private const val AUTO_CHECK = "autoCheck"
    private const val LAST_UP_TO_DATE = "lastUpToDate"
    private const val RECONNECT_BUILD = "reconnectBuild"

    /** A debug build is signed with a different key, so Android would reject every release APK. */
    val enabled = !BuildConfig.DEBUG

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val status = MutableStateFlow<UpdateState>(UpdateState.Idle)
    val state = status.asStateFlow()
    private var attempt: Job? = null

    private fun prefs(context: Context) = context.getSharedPreferences("updates", Context.MODE_PRIVATE)

    fun autoCheck(context: Context): Boolean = prefs(context).getBoolean(AUTO_CHECK, true)

    fun setAutoCheck(context: Context, enabled: Boolean) =
        prefs(context).edit().putBoolean(AUTO_CHECK, enabled).apply()

    /** Only an up-to-date answer counts as the daily check, so a found update shows on every launch. */
    fun checkIfDue(context: Context) {
        if (!enabled) return
        when (status.value) {
            UpdateState.Idle -> discardLeftovers(context)
            UpdateState.Checking, is UpdateState.Downloading, is UpdateState.Installing -> return
            else -> Unit
        }
        val elapsed = System.currentTimeMillis() - prefs(context).getLong(LAST_UP_TO_DATE, 0)
        if (autoCheck(context) && elapsed !in 0 until CHECK_INTERVAL_MS) check(context, quiet = true)
    }

    /** A quiet check leaves an update already on offer on screen while it is refreshed. */
    fun check(context: Context, quiet: Boolean = false) {
        val app = context.applicationContext
        val shown = status.value.takeIf { quiet && it is UpdateState.Available } ?: UpdateState.Checking
        status.value = shown
        scope.launch {
            val result = try {
                val releases = withContext(Dispatchers.IO) {
                    get(RELEASES_URL) { it.bufferedReader().readText() }
                }
                val update = newestUpdate(releases, BuildConfig.VERSION_CODE)
                if (update == null) {
                    prefs(app).edit().putLong(LAST_UP_TO_DATE, System.currentTimeMillis()).apply()
                    UpdateState.UpToDate
                } else {
                    UpdateState.Available(update)
                }
            } catch (error: Exception) {
                when {
                    shown is UpdateState.Available -> shown
                    quiet -> UpdateState.Idle
                    else -> UpdateState.CheckFailed("Could not check for updates: ${error.reason}")
                }
            }
            // Leave an install started meanwhile alone, and keep the error of a still current release.
            val unchanged = result.release != null && result.release == shown.release
            if (status.value == shown && !unchanged) status.value = result
        }
    }

    fun install(context: Context, release: Release) {
        if (status.value !is UpdateState.Available) return
        val app = context.applicationContext
        val installer = app.packageManager.packageInstaller
        status.value = UpdateState.Downloading(release)
        attempt = scope.launch {
            val apk = File(downloads(app), "${UUID.randomUUID()}.apk")
            var sessionId: Int? = null
            try {
                withContext(Dispatchers.IO) {
                    download(release, apk)
                    verify(app, release, apk)
                }
                val id = installer.createSession(sessionParams(app, release))
                sessionId = id
                installer.openSession(id).use { session ->
                    withContext(Dispatchers.IO) { session.write(apk) }
                    apk.delete()
                    setReconnect(app, release, KaisenVpnService.state.value.active != null)
                    status.value = UpdateState.Installing(release, id)
                    session.commit(statusReceiver(app, id))
                }
                // The user can still toggle the tunnel while Android waits for approval.
                KaisenVpnService.state.map { it.active != null }.distinctUntilChanged()
                    .collect { setReconnect(app, release, it) }
            } catch (error: Exception) {
                sessionId?.let { runCatching { installer.abandonSession(it) } }
                if (isActive) endAttempt(app, release, "Could not update: ${error.reason}")
            } finally {
                apk.delete()
            }
        }
    }

    /** From commit on, only Android's own dialog can still call the install off. */
    fun cancel(context: Context) {
        (status.value as? UpdateState.Downloading)?.let { endAttempt(context, it.release) }
    }

    /** Cancelling the attempt also abandons its installer session. */
    private fun endAttempt(context: Context, release: Release, error: String? = null) {
        attempt?.cancel()
        prefs(context).edit().remove(RECONNECT_BUILD).apply()
        status.value = UpdateState.Available(release, error)
    }

    fun showDialog(context: Context) {
        val installing = status.value as? UpdateState.Installing ?: return
        val dialog = installing.dialog ?: return
        status.value = installing.copy(dialogShown = true)
        try {
            context.startActivity(dialog)
        } catch (error: Exception) {
            endAttempt(context, installing.release, "Could not open the installer: ${error.reason}")
        }
    }

    internal fun onInstallStatus(context: Context, intent: Intent) {
        val code = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        if (status.value == UpdateState.Idle && code >= PackageInstaller.STATUS_FAILURE) {
            // The process that started this install has died, but its reconnect marker has not.
            prefs(context).edit().remove(RECONNECT_BUILD).apply()
        }
        val installing = status.value as? UpdateState.Installing ?: return
        if (intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID, 0) != installing.sessionId) return
        when (code) {
            PackageInstaller.STATUS_SUCCESS -> Unit
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val dialog = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (dialog == null) endAttempt(context, installing.release, "Android did not offer the installer.")
                else status.value = installing.copy(dialog = dialog)
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> endAttempt(context, installing.release)
            else -> {
                val reason = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "unknown error"
                endAttempt(context, installing.release, "Android rejected the update: $reason")
            }
        }
    }

    /** Replacing the app kills a running tunnel; only always-on VPN is restarted by Android itself. */
    internal fun onAppReplaced(context: Context) {
        val reconnect = prefs(context).getInt(RECONNECT_BUILD, 0) == BuildConfig.VERSION_CODE
        prefs(context).edit().remove(RECONNECT_BUILD).apply()
        if (reconnect && VpnService.prepare(context) == null) {
            context.startForegroundService(Intent(context, KaisenVpnService::class.java))
        }
    }

    private fun setReconnect(context: Context, release: Release, connected: Boolean) {
        // The installer may kill this process right away, so this cannot be an asynchronous apply().
        prefs(context).edit().putInt(RECONNECT_BUILD, if (connected) release.build else 0).commit()
    }

    /** Drops what an attempt left behind when its process died. */
    private fun discardLeftovers(context: Context) {
        val installer = context.packageManager.packageInstaller
        installer.mySessions.forEach { runCatching { installer.abandonSession(it.sessionId) } }
        downloads(context).listFiles()?.forEach { it.delete() }
        // A marker for this very build belongs to onAppReplaced, which may not have run yet.
        if (prefs(context).getInt(RECONNECT_BUILD, 0) != BuildConfig.VERSION_CODE) {
            prefs(context).edit().remove(RECONNECT_BUILD).apply()
        }
    }

    private fun downloads(context: Context) = File(context.cacheDir, "updates").apply { mkdirs() }

    private fun CoroutineScope.download(release: Release, apk: File) = get(release.apkUrl) { input ->
        apk.outputStream().use { output ->
            val buffer = ByteArray(64 * 1024)
            var written = 0L
            while (true) {
                val count = input.read(buffer)
                ensureActive()
                if (count < 0) break
                output.write(buffer, 0, count)
                written += count
                val progress = written.toFloat() / release.size
                status.update { if (it is UpdateState.Downloading) it.copy(progress = progress) else it }
            }
            if (written != release.size) throw IOException("The download is incomplete.")
        }
    }

    /** Android accepts a reinstall of the same version, so a mislabelled APK would be offered forever. */
    private fun verify(context: Context, release: Release, apk: File) {
        val info = context.packageManager.getPackageArchiveInfo(apk.path, 0)
            ?: throw IOException("The download is not a valid APK.")
        @Suppress("DEPRECATION")
        if (info.packageName != context.packageName || info.versionCode != release.build) {
            throw IOException("The APK does not match the release.")
        }
    }

    private fun PackageInstaller.Session.write(apk: File) =
        openWrite("kaisen.apk", 0, apk.length()).use { output ->
            apk.inputStream().use { it.copyTo(output) }
            fsync(output)
        }

    private fun sessionParams(context: Context, release: Release) =
        PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setAppPackageName(context.packageName)
            setSize(release.size)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }

    private fun statusReceiver(context: Context, sessionId: Int): IntentSender {
        // The installer adds the status as extras, which needs a mutable intent.
        val mutable = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
        return PendingIntent.getBroadcast(
            context,
            sessionId,
            Intent(context, UpdateReceiver::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or mutable,
        ).intentSender
    }

    private inline fun <T> get(url: String, read: (InputStream) -> T): T {
        val connection = URL(url).openConnection() as HttpURLConnection
        try {
            connection.connectTimeout = 15_000
            connection.readTimeout = 30_000
            // The default agent names the device model and OS build.
            connection.setRequestProperty("User-Agent", "Kaisen-Android")
            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) throw IOException("GitHub returned HTTP $code.")
            return read(connection.inputStream)
        } finally {
            connection.disconnect()
        }
    }

    private val Exception.reason get() = localizedMessage ?: javaClass.simpleName
}
