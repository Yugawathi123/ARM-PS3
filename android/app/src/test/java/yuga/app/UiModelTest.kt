package yuga.app

import org.junit.Assert.assertEquals
import org.junit.Test
import yuga.app.ui.HistoryEntry
import yuga.app.ui.Verdict
import yuga.app.ui.homeStats
import yuga.app.ui.splitUrl

/** Display-only helpers of the UI redesign (they never change a verdict). */
class UiModelTest {
    @Test fun splitsAndCirclesSwappedLetter() {
        val u = splitUrl("https", "login.paypa1.com", "paypa1.com", "com", "/signin", "Not a known site", "paypal.com")
        assertEquals("https://", u.scheme); assertEquals("login.", u.sub); assertEquals("paypa1", u.domain)
        assertEquals(".com", u.tld); assertEquals("/signin", u.rest); assertEquals(setOf(5), u.swapped)
        assertEquals("https://login.paypa1.com/signin", u.full)
    }

    @Test fun multiPartSuffixAndNoBrand() {
        val u = splitUrl("http", "sbi.co.in.verify-kyc.top", "verify-kyc.top", "top", "", "Not a known site", null)
        assertEquals("sbi.co.in.", u.sub); assertEquals("verify-kyc", u.domain); assertEquals(".top", u.tld)
        assertEquals(emptySet<Int>(), u.swapped)
        val gov = splitUrl("https", "www.irctc.co.in", "irctc.co.in", "co.in", "/nget", "Official or well-known site", null)
        assertEquals("www.", gov.sub); assertEquals("irctc", gov.domain); assertEquals(".co.in", gov.tld)
    }

    @Test fun differentLengthOrIpIsNotCircled() {
        assertEquals(emptySet<Int>(), splitUrl("https", "paypal-secure.com", "paypal-secure.com", "com", "", "x", "paypal.com").swapped)
        val ip = splitUrl("http", "192.168.1.5", "", "", "/a", "x", null)
        assertEquals("192.168.1.5", ip.domain); assertEquals("", ip.tld)
    }

    @Test fun mixedScriptLettersAreCircled() {
        val u = splitUrl("https", "pаypal.com", "pаypal.com", "com", "", "x", null, mixedScript = true)    // Cyrillic а
        assertEquals(setOf(1), u.swapped)
    }

    @Test fun statsCountWarningsOfTheLastWeek() {
        val now = 1_000_000_000_000L
        val day = 86_400_000L
        val h = listOf(
            HistoryEntry(1, now - day, Verdict.High, "", "", emptyList()),
            HistoryEntry(2, now - 2 * day, Verdict.Suspicious, "", "", emptyList()),
            HistoryEntry(3, now - 3 * day, Verdict.Safe, "", "", emptyList()),
            HistoryEntry(4, now - 9 * day, Verdict.High, "", "", emptyList()),
        )
        val s = homeStats(h, true, now)
        assertEquals(4, s.checked30d); assertEquals(2, s.threatsWeek)
    }
}
