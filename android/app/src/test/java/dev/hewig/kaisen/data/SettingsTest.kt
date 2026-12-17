package dev.hewig.kaisen.data

import org.junit.Assert.assertEquals
import org.junit.Test

class SettingsTest {
    private val kept = StoredProxy(id = "kept", host = "kept.example.com", dialerProxyId = "gone")
    private val gone = StoredProxy(id = "gone", host = "gone.example.com")
    private val settings = Settings(
        profiles = listOf(kept, gone),
        selected = "gone",
        tailscaleProxyId = "gone",
        rules = listOf(
            StoredRule(id = "a", value = "a.example.com", action = StoredRuleAction.PROXY, targetProxyId = "gone"),
            StoredRule(id = "b", value = "b.example.com", action = StoredRuleAction.PROXY, targetProxyId = "kept"),
        ),
    )
    private val unreferenced = Settings(
        profiles = listOf(kept.copy(dialerProxyId = null)),
        rules = listOf(settings.rules[0].copy(targetProxyId = null), settings.rules[1]),
    )

    @Test
    fun deletingAProfileClearsEveryReferenceToIt() {
        assertEquals(unreferenced, settings.withoutProfile("gone"))
    }

    @Test
    fun referencesLeftByAnEarlierBuildAreCleared() {
        val stored = settings.copy(profiles = listOf(kept))
        assertEquals(unreferenced, stored.withoutDanglingReferences())
    }

    @Test
    fun referencesToExistingProfilesAreKept() {
        assertEquals(settings, settings.withoutDanglingReferences())
    }
}
