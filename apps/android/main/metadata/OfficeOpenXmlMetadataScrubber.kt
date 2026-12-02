package org.privacage.android

import org.w3c.dom.Document
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.SAXParseException
import org.xml.sax.helpers.DefaultHandler
import java.io.BufferedOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Collections
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

internal data class OfficeMetadataReport(
    val format: String,
    val inputBytes: Long,
    val outputBytes: Long,
    val corePropertiesRemoved: Int,
    val extendedPropertiesRemoved: Int,
    val customPropertiesRemoved: Int,
    val metadataBytesRemoved: Long,
    val zipEntryCount: Int,
    val normalizedTimestampEntries: Int,
    val warnings: List<String>
) {
    val metadataEntriesRemoved: Int
        get() = corePropertiesRemoved + extendedPropertiesRemoved + customPropertiesRemoved

    fun inspectionSummary(): String = buildString {
        append("Core properties: ").append(corePropertiesRemoved).append('\n')
        append("Extended application properties: ").append(extendedPropertiesRemoved).append('\n')
        append("Custom properties: ").append(customPropertiesRemoved).append('\n')
        append("ZIP entries: ").append(zipEntryCount)
    }

    fun removedSummary(): String = buildString {
        append("Core properties removed: ").append(corePropertiesRemoved).append('\n')
        append("Extended application properties removed: ").append(extendedPropertiesRemoved).append('\n')
        append("Custom properties removed: ").append(customPropertiesRemoved).append('\n')
        append("Metadata XML bytes reduced: ").append(metadataBytesRemoved).append('\n')
        append("ZIP entry timestamps normalized: ").append(normalizedTimestampEntries)
    }
}

/**
 * Removes only package-level Core, Extended and Custom property elements from transitional
 * DOCX, XLSX and PPTX Open Packaging Convention archives. Other document content is preserved.
 */
internal object OfficeOpenXmlMetadataScrubber {
    const val DEFAULT_MAX_INPUT_BYTES = 100L * 1024 * 1024
    const val MAX_ENTRIES = 4_096
    const val MAX_ENTRY_BYTES = 64L * 1024 * 1024
    const val MAX_TOTAL_UNCOMPRESSED_BYTES = 200L * 1024 * 1024
    const val MAX_COMPRESSION_RATIO = 200L
    const val MAX_METADATA_XML_BYTES = 256 * 1024
    const val MAX_CONTENT_TYPES_BYTES = 1024 * 1024
    const val MAX_OUTPUT_BYTES = 225L * 1024 * 1024
    private const val BUFFER_BYTES = 8 * 1024

    private const val CONTENT_TYPES_PATH = "[Content_Types].xml"
    private const val ROOT_RELATIONSHIPS_PATH = "_rels/.rels"
    private const val CORE_PROPERTIES_PATH = "docProps/core.xml"
    private const val EXTENDED_PROPERTIES_PATH = "docProps/app.xml"
    private const val CUSTOM_PROPERTIES_PATH = "docProps/custom.xml"

    private const val CONTENT_TYPES_NAMESPACE =
        "http://schemas.openxmlformats.org/package/2006/content-types"
    private const val PACKAGE_RELATIONSHIPS_NAMESPACE =
        "http://schemas.openxmlformats.org/package/2006/relationships"
    private const val CORE_PROPERTIES_NAMESPACE =
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    private const val EXTENDED_PROPERTIES_NAMESPACE =
        "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
    private const val CUSTOM_PROPERTIES_NAMESPACE =
        "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
    private const val OFFICE_DOCUMENT_RELATIONSHIP =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"

    private data class MainPart(val format: String, val path: String, val contentType: String)
    private data class ArchiveInventory(val entries: List<ZipEntry>)
    private data class PropertyCounts(
        val core: Int,
        val extended: Int,
        val custom: Int,
        val bytesReduced: Long
    )

    private val mainParts = listOf(
        MainPart(
            "docx",
            "word/document.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        ),
        MainPart(
            "xlsx",
            "xl/workbook.xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        ),
        MainPart(
            "pptx",
            "ppt/presentation.xml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        )
    )

    private val warnings = listOf(
        "Only package-level core, extended and custom properties in docProps/ are removed. " +
            "Comments, tracked changes, document text, author names embedded in content, custom XML, " +
            "embedded files and thumbnails may remain.",
        "Macro-enabled, encrypted, digitally signed, strict-OOXML and other ZIP packages are not supported.",
        "ZIP entry timestamps are normalized. This does not remove every possible ZIP extra field or prove that all identifying metadata is absent."
    )

    /**
     * Returns null only for a non-ZIP file. An unrecognized or invalid ZIP is rejected.
     */
    fun inspectIfSupported(
        input: File,
        maxBytes: Long = DEFAULT_MAX_INPUT_BYTES
    ): OfficeMetadataReport? {
        validateFile(input, maxBytes)
        if (!hasLocalZipSignature(input)) return null
        return try {
            ZipFile(input).use { archive -> inspectArchive(archive, input.length()) }
        } catch (exception: IOException) {
            throw exception
        } catch (exception: Exception) {
            throw IOException("The Office package could not be inspected safely.", exception)
        }
    }

    /**
     * Writes a separate copy and independently reopens it before atomic publication.
     * The input is never overwritten.
     */
    fun scrub(
        input: File,
        output: File,
        maxBytes: Long = DEFAULT_MAX_INPUT_BYTES
    ): OfficeMetadataReport {
        val before = inspectIfSupported(input, maxBytes)
            ?: throw IOException("Selected file is not a supported Office Open XML document.")
        ensureDistinctFiles(input, output)
        val parent = output.absoluteFile.parentFile
            ?: throw IOException("The output file has no parent directory.")
        if (!parent.isDirectory) throw IOException("The output directory does not exist.")

        val temporary = File.createTempFile(".privacage-office-", ".tmp", parent)
        try {
            ZipFile(input).use { archive ->
                val inventory = validateArchive(archive, input.length())
                rejectDigitalSignatures(inventory.entries)
                ZipOutputStream(BufferedOutputStream(FileOutputStream(temporary))).use { destination ->
                    destination.setLevel(Deflater.DEFAULT_COMPRESSION)
                    for (entry in inventory.entries) {
                        val target = ZipEntry(entry.name).apply {
                            time = 0L
                            comment = null
                            if (entry.isDirectory) {
                                method = ZipEntry.STORED
                                size = 0L
                                compressedSize = 0L
                                crc = 0L
                            } else {
                                method = ZipEntry.DEFLATED
                            }
                        }
                        destination.putNextEntry(target)
                        if (entry.isDirectory) {
                            destination.closeEntry()
                            continue
                        }

                        if (replacementFor(entry.name) != null) {
                            val original = readEntryBytes(archive, entry, MAX_METADATA_XML_BYTES)
                            try {
                                val root = parsePropertyPart(entry.name, original)
                                if (countDirectElementChildren(root) > 0) {
                                    destination.write(checkNotNull(replacementFor(entry.name)))
                                } else {
                                    destination.write(original)
                                }
                            } finally {
                                original.fill(0)
                            }
                        } else {
                            copyVerifiedEntry(archive, entry, destination)
                        }
                        destination.closeEntry()
                    }
                    destination.finish()
                    destination.flush()
                }
            }

            FileOutputStream(temporary, true).use { it.fd.sync() }
            if (temporary.length() !in 1..MAX_OUTPUT_BYTES) {
                throw IOException("Cleaned Office package exceeds the output size limit.")
            }
            val verification = inspectIfSupported(temporary, MAX_OUTPUT_BYTES)
                ?: throw IOException("Cleaned output is no longer an Office Open XML package.")
            if (verification.format != before.format || verification.metadataEntriesRemoved != 0) {
                throw IOException("The cleaned Office package failed its independent metadata verification.")
            }

            try {
                Files.move(
                    temporary.toPath(),
                    output.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (exception: AtomicMoveNotSupportedException) {
                throw IOException(
                    "The filesystem cannot atomically publish the cleaned Office copy.",
                    exception
                )
            }

            return before.copy(
                outputBytes = output.length(),
                normalizedTimestampEntries = before.zipEntryCount
            )
        } catch (exception: Exception) {
            temporary.delete()
            if (exception is IOException) throw exception
            throw IOException("The Office metadata-cleaning operation failed safely.", exception)
        } finally {
            temporary.delete()
        }
    }

    private fun inspectArchive(archive: ZipFile, inputBytes: Long): OfficeMetadataReport {
        val inventory = validateArchive(archive, inputBytes)
        rejectDigitalSignatures(inventory.entries)
        val byName = inventory.entries.associateBy { it.name }

        val contentTypesBytes = readRequiredPart(
            archive, byName, CONTENT_TYPES_PATH, MAX_CONTENT_TYPES_BYTES
        )
        val relationshipsBytes = readRequiredPart(
            archive, byName, ROOT_RELATIONSHIPS_PATH, MAX_METADATA_XML_BYTES
        )
        val contentTypes = parseXml(contentTypesBytes, CONTENT_TYPES_PATH)
        val relationships = parseXml(relationshipsBytes, ROOT_RELATIONSHIPS_PATH)
        contentTypesBytes.fill(0)
        relationshipsBytes.fill(0)

        val mainPart = identifyMainPart(contentTypes, relationships, byName)
        val propertyCounts = readPropertyCounts(archive, byName)
        val parsedPaths = setOf(
            CONTENT_TYPES_PATH,
            ROOT_RELATIONSHIPS_PATH,
            CORE_PROPERTIES_PATH,
            EXTENDED_PROPERTIES_PATH,
            CUSTOM_PROPERTIES_PATH
        )
        for (entry in inventory.entries) {
            if (entry.name !in parsedPaths && !entry.isDirectory) verifyEntry(archive, entry)
        }

        return OfficeMetadataReport(
            format = mainPart.format,
            inputBytes = inputBytes,
            outputBytes = inputBytes,
            corePropertiesRemoved = propertyCounts.core,
            extendedPropertiesRemoved = propertyCounts.extended,
            customPropertiesRemoved = propertyCounts.custom,
            metadataBytesRemoved = propertyCounts.bytesReduced,
            zipEntryCount = inventory.entries.count { !it.isDirectory },
            normalizedTimestampEntries = 0,
            warnings = warnings
        )
    }

    private fun validateFile(input: File, maxBytes: Long) {
        if (maxBytes <= 0L) throw IOException("The Office package size limit must be positive.")
        if (!input.isFile || !input.canRead()) {
            throw IOException("The selected Office file is not readable.")
        }
        if (input.length() > maxBytes) {
            throw IOException("The selected Office file exceeds the configured processing limit.")
        }
    }

    private fun hasLocalZipSignature(input: File): Boolean =
        FileInputStream(input).use { stream ->
            val signature = ByteArray(4)
            val count = stream.read(signature)
            count == 4 &&
                signature[0] == 0x50.toByte() &&
                signature[1] == 0x4b.toByte() &&
                signature[2] == 0x03.toByte() &&
                signature[3] == 0x04.toByte()
        }

    private fun validateArchive(archive: ZipFile, inputBytes: Long): ArchiveInventory {
        val entries = Collections.list(archive.entries())
        if (entries.isEmpty() || entries.size > MAX_ENTRIES) {
            throw IOException("Office ZIP entry count is empty or exceeds the 4,096-entry limit.")
        }

        val names = HashSet<String>(entries.size)
        var totalUncompressed = 0L
        for (entry in entries) {
            validateEntryName(entry.name)
            if (!names.add(entry.name)) {
                throw IOException("Office ZIP contains duplicate package entry names.")
            }
            if (entry.size < 0L || entry.compressedSize < 0L || entry.size > MAX_ENTRY_BYTES) {
                throw IOException("Office ZIP contains an entry outside the supported size limits.")
            }
            if (entry.method != ZipEntry.STORED && entry.method != ZipEntry.DEFLATED) {
                throw IOException("Office ZIP uses an unsupported compression method.")
            }
            if (entry.size > 0L && entry.compressedSize == 0L) {
                throw IOException("Office ZIP contains an invalid zero-length compressed entry.")
            }
            if (entry.compressedSize > 0L &&
                entry.size / entry.compressedSize > MAX_COMPRESSION_RATIO
            ) {
                throw IOException("Office ZIP contains an entry with an excessive compression ratio.")
            }
            totalUncompressed = try {
                Math.addExact(totalUncompressed, entry.size)
            } catch (exception: ArithmeticException) {
                throw IOException("Office ZIP uncompressed size overflowed.", exception)
            }
            if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES) {
                throw IOException("Office ZIP exceeds the total uncompressed size limit.")
            }
            if (entry.isDirectory && entry.size != 0L) {
                throw IOException("Office ZIP directory entries must be empty.")
            }
        }
        if (inputBytes <= 0L) throw IOException("Office ZIP input is empty.")
        return ArchiveInventory(entries)
    }

    private fun validateEntryName(name: String) {
        if (name.isBlank() || name.startsWith("/") || name.startsWith("\\") ||
            name.contains('\\') || name.contains('\u0000') || name.contains(':') ||
            name.contains("//")
        ) {
            throw IOException("Office ZIP contains an unsafe package entry path.")
        }
        val segments = name.split('/')
        if (segments.any { it == "." || it == ".." } ||
            segments.dropLast(1).any { it.isEmpty() }
        ) {
            throw IOException("Office ZIP contains a non-canonical package entry path.")
        }
    }

    private fun rejectDigitalSignatures(entries: List<ZipEntry>) {
        if (entries.any { it.name.startsWith("_xmlsignatures/") }) {
            throw IOException(
                "Digitally signed Office packages are not rewritten because metadata cleaning would invalidate their signatures."
            )
        }
    }

    private fun identifyMainPart(
        contentTypes: Document,
        relationships: Document,
        entries: Map<String, ZipEntry>
    ): MainPart {
        val contentRoot = contentTypes.documentElement
        if (localName(contentRoot) != "Types" ||
            contentRoot.namespaceURI != CONTENT_TYPES_NAMESPACE
        ) {
            throw IOException("Office package content types have an unsupported XML root.")
        }
        val relationshipRoot = relationships.documentElement
        if (localName(relationshipRoot) != "Relationships" ||
            relationshipRoot.namespaceURI != PACKAGE_RELATIONSHIPS_NAMESPACE
        ) {
            throw IOException("Office package relationships have an unsupported XML root.")
        }

        val relationshipNodes = relationships.getElementsByTagNameNS(
            PACKAGE_RELATIONSHIPS_NAMESPACE, "Relationship"
        )
        val officeTargets = ArrayList<String>()
        for (index in 0 until relationshipNodes.length) {
            val relationship = relationshipNodes.item(index) as? Element ?: continue
            if (relationship.getAttribute("Type") == OFFICE_DOCUMENT_RELATIONSHIP) {
                val targetMode = relationship.getAttribute("TargetMode")
                if (targetMode.isNotEmpty() && targetMode != "Internal") {
                    throw IOException("Office package main-document relationship must be internal.")
                }
                officeTargets += relationship.getAttribute("Target").removePrefix("/")
            }
        }
        if (officeTargets.size != 1) {
            throw IOException("Office package must contain exactly one internal officeDocument relationship.")
        }

        val matches = mainParts.filter { part ->
            if (officeTargets.single() != part.path || entries[part.path] == null) return@filter false
            val overrides = contentTypes.getElementsByTagNameNS(CONTENT_TYPES_NAMESPACE, "Override")
            (0 until overrides.length).any { index ->
                val override = overrides.item(index) as? Element ?: return@any false
                override.getAttribute("PartName") == "/" + part.path &&
                    override.getAttribute("ContentType") == part.contentType
            }
        }
        if (matches.size != 1) {
            throw IOException("ZIP package is not a supported transitional DOCX, XLSX or PPTX document.")
        }
        return matches.single()
    }

    private fun readPropertyCounts(
        archive: ZipFile,
        entries: Map<String, ZipEntry>
    ): PropertyCounts {
        fun count(path: String, replacement: ByteArray): Pair<Int, Long> {
            val entry = entries[path] ?: return 0 to 0L
            val bytes = readEntryBytes(archive, entry, MAX_METADATA_XML_BYTES)
            try {
                val root = parsePropertyPart(path, bytes)
                val count = countDirectElementChildren(root)
                val reduced = if (count > 0) {
                    (bytes.size - replacement.size).coerceAtLeast(0).toLong()
                } else {
                    0L
                }
                return count to reduced
            } finally {
                bytes.fill(0)
            }
        }

        val core = count(CORE_PROPERTIES_PATH, CORE_PROPERTIES_EMPTY_XML)
        val extended = count(EXTENDED_PROPERTIES_PATH, EXTENDED_PROPERTIES_EMPTY_XML)
        val custom = count(CUSTOM_PROPERTIES_PATH, CUSTOM_PROPERTIES_EMPTY_XML)
        return PropertyCounts(
            core = core.first,
            extended = extended.first,
            custom = custom.first,
            bytesReduced = core.second + extended.second + custom.second
        )
    }

    private fun readRequiredPart(
        archive: ZipFile,
        entries: Map<String, ZipEntry>,
        path: String,
        maxBytes: Int
    ): ByteArray {
        val entry = entries[path] ?: throw IOException("Office package is missing " + path + ".")
        if (entry.isDirectory) throw IOException("Office package part is a directory: " + path)
        return readEntryBytes(archive, entry, maxBytes)
    }

    private fun parsePropertyPart(path: String, bytes: ByteArray): Element {
        val document = parseXml(bytes, path)
        val root = document.documentElement
            ?: throw IOException("Office metadata part has no document element: " + path)
        val expected = when (path) {
            CORE_PROPERTIES_PATH -> "coreProperties" to CORE_PROPERTIES_NAMESPACE
            EXTENDED_PROPERTIES_PATH -> "Properties" to EXTENDED_PROPERTIES_NAMESPACE
            CUSTOM_PROPERTIES_PATH -> "Properties" to CUSTOM_PROPERTIES_NAMESPACE
            else -> throw IOException("Unsupported Office metadata part.")
        }
        if (localName(root) != expected.first || root.namespaceURI != expected.second) {
            throw IOException("Office metadata part has an unexpected XML root: " + path)
        }
        return root
    }

    private fun parseXml(bytes: ByteArray, label: String): Document {
        if (bytes.isEmpty() || bytes.size > MAX_CONTENT_TYPES_BYTES) {
            throw IOException("Office XML part is empty or exceeds its parser size limit: " + label)
        }
        try {
            val factory = DocumentBuilderFactory.newInstance()
            factory.isNamespaceAware = true
            factory.isXIncludeAware = false
            factory.isExpandEntityReferences = false
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false)
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false)
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false)
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            val builder = factory.newDocumentBuilder()
            builder.setErrorHandler(object : DefaultHandler() {
                override fun warning(exception: SAXParseException) { throw exception }
                override fun error(exception: SAXParseException) { throw exception }
                override fun fatalError(exception: SAXParseException) { throw exception }
            })
            return ByteArrayInputStream(bytes).use { builder.parse(it) }
        } catch (exception: Exception) {
            throw IOException(
                "Office XML part is malformed or requires a prohibited external resource: " + label,
                exception
            )
        }
    }

    private fun localName(element: Element): String =
        element.localName ?: element.nodeName.substringAfter(':')

    private fun countDirectElementChildren(root: Element): Int {
        var count = 0
        val children = root.childNodes
        for (index in 0 until children.length) {
            if (children.item(index).nodeType == Node.ELEMENT_NODE) count++
        }
        return count
    }

    private fun replacementFor(path: String): ByteArray? = when (path) {
        CORE_PROPERTIES_PATH -> CORE_PROPERTIES_EMPTY_XML
        EXTENDED_PROPERTIES_PATH -> EXTENDED_PROPERTIES_EMPTY_XML
        CUSTOM_PROPERTIES_PATH -> CUSTOM_PROPERTIES_EMPTY_XML
        else -> null
    }

    private fun readEntryBytes(archive: ZipFile, entry: ZipEntry, maxBytes: Int): ByteArray {
        if (entry.size > maxBytes.toLong()) {
            throw IOException("Office XML part exceeds its size limit: " + entry.name)
        }
        val output = ByteArrayOutputStream(entry.size.toInt().coerceAtLeast(0))
        val crc = CRC32()
        val buffer = ByteArray(BUFFER_BYTES)
        var total = 0L
        try {
            archive.getInputStream(entry).use { input ->
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    total += count.toLong()
                    if (total > maxBytes.toLong() || total > entry.size) {
                        throw IOException("Office ZIP entry expanded beyond its declared size.")
                    }
                    crc.update(buffer, 0, count)
                    output.write(buffer, 0, count)
                }
            }
            verifyEntryEnd(entry, total, crc.value)
            return output.toByteArray()
        } finally {
            buffer.fill(0)
        }
    }

    private fun verifyEntry(archive: ZipFile, entry: ZipEntry) {
        val crc = CRC32()
        val buffer = ByteArray(BUFFER_BYTES)
        var total = 0L
        try {
            archive.getInputStream(entry).use { input ->
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    total += count.toLong()
                    if (total > entry.size) throw IOException("Office ZIP entry expanded beyond its declared size.")
                    crc.update(buffer, 0, count)
                }
            }
            verifyEntryEnd(entry, total, crc.value)
        } finally {
            buffer.fill(0)
        }
    }

    private fun copyVerifiedEntry(archive: ZipFile, entry: ZipEntry, output: ZipOutputStream) {
        val crc = CRC32()
        val buffer = ByteArray(BUFFER_BYTES)
        var total = 0L
        try {
            archive.getInputStream(entry).use { input ->
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    total += count.toLong()
                    if (total > entry.size) throw IOException("Office ZIP entry expanded beyond its declared size.")
                    crc.update(buffer, 0, count)
                    output.write(buffer, 0, count)
                }
            }
            verifyEntryEnd(entry, total, crc.value)
        } finally {
            buffer.fill(0)
        }
    }

    private fun verifyEntryEnd(entry: ZipEntry, actualSize: Long, actualCrc: Long) {
        if (actualSize != entry.size || actualCrc != entry.crc) {
            throw IOException("Office ZIP entry failed its size or CRC integrity check: " + entry.name)
        }
    }

    private fun ensureDistinctFiles(input: File, output: File) {
        if (input.canonicalFile == output.canonicalFile) {
            throw IOException("Office input and output files must be different.")
        }
    }

    private val CORE_PROPERTIES_EMPTY_XML = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<cp:coreProperties xmlns:cp=\"" + CORE_PROPERTIES_NAMESPACE + "\" " +
            "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" " +
            "xmlns:dcterms=\"http://purl.org/dc/terms/\" " +
            "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"/>"
        ).toByteArray(Charsets.UTF_8)

    private val EXTENDED_PROPERTIES_EMPTY_XML = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<Properties xmlns=\"" + EXTENDED_PROPERTIES_NAMESPACE + "\" " +
            "xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\"/>"
        ).toByteArray(Charsets.UTF_8)

    private val CUSTOM_PROPERTIES_EMPTY_XML = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" +
            "<Properties xmlns=\"" + CUSTOM_PROPERTIES_NAMESPACE + "\" " +
            "xmlns:vt=\"http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes\"/>"
        ).toByteArray(Charsets.UTF_8)
}
