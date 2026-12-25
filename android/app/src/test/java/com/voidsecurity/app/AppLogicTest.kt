package com.voidsecurity.app

import com.voidsecurity.app.security.VolatileSecretCache
import com.voidsecurity.app.ui.components.MarkdownBlock
import com.voidsecurity.app.ui.components.parseSafeMarkdown
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLogicTest {

    @Test
    fun safeMarkdownParsesHeadingsBulletsAndParagraphsWithoutHtmlExecution() {
        val raw = """
            ## Recovery
            - **Key 1:** YubiKey 5C
            - <script>alert(1)</script>
            Plain line with `void run`
        """.trimIndent()
        val blocks = parseSafeMarkdown(raw)
        assertEquals(4, blocks.size)
        assertTrue(blocks[0] is MarkdownBlock.Heading)
        assertEquals("Recovery", (blocks[0] as MarkdownBlock.Heading).text)
        assertTrue(blocks[1] is MarkdownBlock.Bullet)
        assertEquals("<script>alert(1)</script>", (blocks[2] as MarkdownBlock.Bullet).text)
        assertTrue(blocks[3] is MarkdownBlock.Paragraph)
    }

    @Test
    fun volatileSecretCacheExpiresAndWipesImmediately() {
        val cache = VolatileSecretCache(defaultTtlMs = 30_000L)
        cache.put("entry-1", "s3cr3t!", nowMs = 1_000L)
        assertEquals("s3cr3t!", cache.get("entry-1", nowMs = 10_000L))
        assertNull(cache.get("entry-1", nowMs = 40_000L))
        assertEquals(0, cache.size())

        cache.put("entry-2", "another", nowMs = 50_000L)
        assertEquals(1, cache.size())
        cache.wipeAll()
        assertEquals(0, cache.size())
        assertNull(cache.get("entry-2", nowMs = 50_500L))
    }
}
