// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WGnetAudit contributors

package com.wgnetaudit.interact.net

import com.wgnetaudit.interact.ProtocolException

/** Elemento XML con el nombre local (sin prefijo de espacio de nombres). */
class XmlElement(val name: String, val attributes: Map<String, String>, val children: List<XmlElement>, val text: String) {
    fun child(name: String): XmlElement? = children.firstOrNull { it.name.equals(name, ignoreCase = true) }

    fun children(name: String): List<XmlElement> = children.filter { it.name.equals(name, ignoreCase = true) }

    /** Primer descendiente (en profundidad, incluido este) con ese nombre. */
    fun find(name: String): XmlElement? {
        if (this.name.equals(name, ignoreCase = true)) return this
        for (c in children) c.find(name)?.let { return it }
        return null
    }

    fun findAll(name: String): List<XmlElement> = buildList { collect(name, this) }

    private fun collect(name: String, into: MutableList<XmlElement>) {
        if (this.name.equals(name, ignoreCase = true)) into += this
        children.forEach { it.collect(name, into) }
    }

    /** Texto de un descendiente, sin espacios alrededor; nulo si no existe o está vacío. */
    fun textOf(name: String): String? = find(name)?.text?.trim()?.ifEmpty { null }

    fun attribute(name: String): String? = attributes.entries.firstOrNull { it.key.substringAfter(':').equals(name, ignoreCase = true) }?.value
}

/**
 * Parser XML mínimo para SOAP y descripciones UPnP (FR-INT-06.7). Rechaza `DOCTYPE` y entidades
 * propias (sin XXE ni expansión de entidades) y limita tamaño, profundidad y número de elementos.
 */
object MiniXml {
    const val MAX_SIZE = 1_048_576
    private const val MAX_DEPTH = 64
    private const val MAX_ELEMENTS = 20_000
    private const val MAX_TEXT = 262_144

    fun parse(xml: String): XmlElement {
        if (xml.length > MAX_SIZE) throw ProtocolException("XML demasiado grande")
        return Parser(xml).document()
    }

    private class Builder(val name: String, val attributes: Map<String, String>) {
        val children = mutableListOf<XmlElement>()
        val text = StringBuilder()
        fun build() = XmlElement(name, attributes, children, text.toString())
    }

    private class Parser(val s: String) {
        var i = 0
        var elements = 0

        fun document(): XmlElement {
            val stack = ArrayDeque<Builder>()
            var root: XmlElement? = null
            while (i < s.length) {
                if (s[i] != '<') {
                    val end = s.indexOf('<', i).let { if (it < 0) s.length else it }
                    stack.lastOrNull()?.appendText(decode(s.substring(i, end)))
                    i = end
                    continue
                }
                when {
                    s.startsWith("<?", i) -> skipPast("?>")
                    s.startsWith("<!--", i) -> skipPast("-->")
                    s.startsWith("<![CDATA[", i) -> {
                        val end = s.indexOf("]]>", i + CDATA.length)
                        if (end < 0) throw ProtocolException("CDATA sin cerrar")
                        stack.lastOrNull()?.appendText(s.substring(i + CDATA.length, end))
                        i = end + CDATA_END.length
                    }
                    s.startsWith("<!", i) -> throw ProtocolException("XML con DOCTYPE o entidades: no se procesa")
                    s.startsWith("</", i) -> {
                        val end = s.indexOf('>', i)
                        if (end < 0) throw ProtocolException("Etiqueta sin cerrar")
                        val name = localName(s.substring(i + 2, end).trim())
                        val open = stack.removeLastOrNull() ?: throw ProtocolException("Cierre inesperado: $name")
                        if (!open.name.equals(name, ignoreCase = true)) throw ProtocolException("Cierre de $name dentro de ${open.name}")
                        val element = open.build()
                        if (stack.isEmpty()) root = root ?: element else stack.last().children += element
                        i = end + 1
                    }
                    else -> {
                        val (builder, selfClosing) = openTag()
                        if (++elements > MAX_ELEMENTS) throw ProtocolException("XML con demasiados elementos")
                        if (selfClosing) {
                            val element = builder.build()
                            if (stack.isEmpty()) root = root ?: element else stack.last().children += element
                        } else {
                            if (stack.size >= MAX_DEPTH) throw ProtocolException("XML demasiado profundo")
                            stack.addLast(builder)
                        }
                    }
                }
            }
            if (stack.isNotEmpty()) throw ProtocolException("XML truncado")
            return root ?: throw ProtocolException("XML vacío")
        }

        private fun Builder.appendText(t: String) {
            if (text.length + t.length > MAX_TEXT) throw ProtocolException("Texto XML demasiado largo")
            text.append(t)
        }

        private fun skipPast(marker: String) {
            val end = s.indexOf(marker, i)
            if (end < 0) throw ProtocolException("XML truncado")
            i = end + marker.length
        }

        private fun openTag(): Pair<Builder, Boolean> {
            i++ // '<'
            val nameStart = i
            while (i < s.length && !s[i].isWhitespace() && s[i] != '>' && s[i] != '/') i++
            val name = localName(s.substring(nameStart, i))
            if (name.isEmpty()) throw ProtocolException("Etiqueta sin nombre")
            val attributes = LinkedHashMap<String, String>()
            while (true) {
                while (i < s.length && s[i].isWhitespace()) i++
                if (i >= s.length) throw ProtocolException("Etiqueta sin cerrar")
                when (s[i]) {
                    '>' -> { i++; return Builder(name, attributes) to false }
                    '/' -> {
                        if (s.getOrNull(i + 1) != '>') throw ProtocolException("Etiqueta mal formada")
                        i += 2
                        return Builder(name, attributes) to true
                    }
                }
                val keyStart = i
                while (i < s.length && s[i] != '=' && !s[i].isWhitespace() && s[i] != '>' && s[i] != '/') i++
                val key = s.substring(keyStart, i)
                while (i < s.length && s[i].isWhitespace()) i++
                if (s.getOrNull(i) != '=') throw ProtocolException("Atributo sin valor: $key")
                i++
                while (i < s.length && s[i].isWhitespace()) i++
                val quote = s.getOrNull(i)
                if (quote != '"' && quote != '\'') throw ProtocolException("Atributo sin comillas: $key")
                val end = s.indexOf(quote, i + 1)
                if (end < 0) throw ProtocolException("Atributo sin cerrar")
                if (attributes.size < MAX_ATTRIBUTES) attributes[key] = decode(s.substring(i + 1, end))
                i = end + 1
            }
        }

        private fun localName(qname: String) = qname.substringAfter(':')

        companion object {
            const val CDATA = "<![CDATA["
            const val CDATA_END = "]]>"
            const val MAX_ATTRIBUTES = 64
        }
    }

    /** Solo las cinco entidades predefinidas y las numéricas. */
    internal fun decode(text: String): String {
        if ('&' !in text) return text
        val sb = StringBuilder(text.length)
        var i = 0
        while (i < text.length) {
            val c = text[i]
            val semi = if (c == '&') text.indexOf(';', i) else -1
            if (semi < 0 || semi - i > MAX_ENTITY) {
                sb.append(c)
                i++
                continue
            }
            val entity = text.substring(i + 1, semi)
            val decoded = when {
                entity == "lt" -> "<"
                entity == "gt" -> ">"
                entity == "amp" -> "&"
                entity == "quot" -> "\""
                entity == "apos" -> "'"
                entity.startsWith("#x") || entity.startsWith("#X") -> entity.drop(2).toIntOrNull(HEX)?.let(::codePoint)
                entity.startsWith("#") -> entity.drop(1).toIntOrNull()?.let(::codePoint)
                else -> null
            }
            if (decoded == null) {
                sb.append(c)
                i++
            } else {
                sb.append(decoded)
                i = semi + 1
            }
        }
        return sb.toString()
    }

    private fun codePoint(cp: Int): String? = if (Character.isValidCodePoint(cp) && cp != 0) String(Character.toChars(cp)) else null

    /** Escapa texto para meterlo en un elemento o atributo. */
    fun escape(text: String): String = buildString(text.length) {
        text.forEach {
            when (it) {
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '&' -> append("&amp;")
                '"' -> append("&quot;")
                '\'' -> append("&apos;")
                else -> append(it)
            }
        }
    }

    private const val MAX_ENTITY = 10
    private const val HEX = 16
}
