package com.voidsecurity.app.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.voidsecurity.app.ui.theme.LocalVoidTokens
import com.voidsecurity.app.ui.theme.VoidColors
import com.voidsecurity.app.ui.theme.VoidFonts

sealed interface MarkdownBlock {
    data class Heading(val level: Int, val text: String) : MarkdownBlock
    data class Bullet(val text: String) : MarkdownBlock
    data class Paragraph(val text: String) : MarkdownBlock
}

/**
 * Pure Kotlin safe Markdown parser (zero WebView / zero HTML execution surface,
 * eliminating the XSS vector called out in RFC 0001 §2.2 & RFC 0003 §8).
 */
fun parseSafeMarkdown(raw: String): List<MarkdownBlock> {
    if (raw.isBlank()) return emptyList()
    return raw.lineSequence()
        .map { it.trimEnd() }
        .filter { it.isNotBlank() }
        .map { line ->
            val trimmed = line.trimStart()
            when {
                trimmed.startsWith("### ") -> MarkdownBlock.Heading(3, trimmed.removePrefix("### "))
                trimmed.startsWith("## ") -> MarkdownBlock.Heading(2, trimmed.removePrefix("## "))
                trimmed.startsWith("# ") -> MarkdownBlock.Heading(1, trimmed.removePrefix("# "))
                trimmed.startsWith("- ") || trimmed.startsWith("* ") ->
                    MarkdownBlock.Bullet(trimmed.drop(2))
                else -> MarkdownBlock.Paragraph(trimmed)
            }
        }
        .toList()
}

private fun formatInlineSpans(text: String): AnnotatedString = buildAnnotatedString {
    var i = 0
    while (i < text.length) {
        when {
            text.startsWith("**", i) -> {
                val end = text.indexOf("**", i + 2)
                if (end > i + 2) {
                    pushStyle(SpanStyle(fontWeight = FontWeight.SemiBold))
                    append(text.substring(i + 2, end))
                    pop()
                    i = end + 2
                } else {
                    append(text[i])
                    i++
                }
            }
            text[i] == '`' -> {
                val end = text.indexOf('`', i + 1)
                if (end > i + 1) {
                    pushStyle(
                        SpanStyle(
                            fontFamily = VoidFonts.Mono,
                            color = VoidColors.CyanHorizon,
                        ),
                    )
                    append(text.substring(i + 1, end))
                    pop()
                    i = end + 1
                } else {
                    append(text[i])
                    i++
                }
            }
            else -> {
                append(text[i])
                i++
            }
        }
    }
}

@Composable
fun SafeMarkdownText(markdown: String, modifier: Modifier = Modifier) {
    val blocks = parseSafeMarkdown(markdown)
    val tokens = LocalVoidTokens.current
    Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        blocks.forEach { block ->
            when (block) {
                is MarkdownBlock.Heading -> Text(
                    text = block.text,
                    style = when (block.level) {
                        1 -> MaterialTheme.typography.titleLarge
                        2 -> MaterialTheme.typography.titleMedium
                        else -> MaterialTheme.typography.labelLarge
                    },
                    color = MaterialTheme.colorScheme.onSurface,
                )
                is MarkdownBlock.Bullet -> Row(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "•  ",
                        style = MaterialTheme.typography.bodyMedium,
                        color = VoidColors.VioletSoft,
                    )
                    Text(
                        text = formatInlineSpans(block.text),
                        style = MaterialTheme.typography.bodyMedium,
                        color = tokens.textSoft,
                    )
                }
                is MarkdownBlock.Paragraph -> Text(
                    text = formatInlineSpans(block.text),
                    style = MaterialTheme.typography.bodyMedium,
                    color = tokens.textSoft,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }
        }
    }
}
