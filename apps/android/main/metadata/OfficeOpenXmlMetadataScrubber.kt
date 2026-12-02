package org.privacage.android

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.BufferedOutputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.URI
import java.util.Locale
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Collections
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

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
    private const val CORE_PROPERTIES_RELATIONSHIP =
        "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties"
    private const val EXTENDED_PROPERTIES_RELATIONSHIP =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties"
    private const val CUSTOM_PROPERTIES_RELATIONSHIP =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties"
    private const val CORE_PROPERTIES_CONTENT_TYPE =
        "application/vnd.openxmlformats-package.core-properties+xml"
    private const val EXTENDED_PROPERTIES_CONTENT_TYPE =
        "application/vnd.openxmlformats-officedocument.extended-properties+xml"
    private const val CUSTOM_PROPERTIES_CONTENT_TYPE =
        "application/vnd.openxmlformats-officedocument.custom-properties+xml"

    private const val MAX_XML_DEPTH = 64
    private const val MAX_XML_ELEMENTS = 8_192
    private const val MAX_XML_ATTRIBUTES_PER_ELEMENT = 64
    private const val MAX_XML_ATTRIBUTE_CHARS = 16_384

    private data class MainPart(val format: String, val path: String, val contentType: String)
    private data class ArchiveInventory(
        val entries: List<ZipEntry>,
        val entriesByPartName: Map<String, ZipEntry>
    )
    private enum class OfficePropertyKind { CORE, EXTENDED, CUSTOM }
    private data class MetadataPart(val kind: OfficePropertyKind, val entry: ZipEntry)
    private data class PackageRelationship(
        val id: String,
        val type: String,
        val target: String,
        val targetMode: String
    )
    private data class ContentTypeMappings(
        val defaults: Map<String, String>,
        val overrides: Map<String, String>
    )
    private data class ArchiveInspection(
        val inventory: ArchiveInventory,
        val metadataParts: List<MetadataPart>,
        val report: OfficeMetadataReport
    )
    private data class XmlChild(
        val name: String,
        val namespace: String,
        val attributes: Map<String, String>
    )
    private data class ParsedXml(
        val rootName: String,
        val rootNamespace: String,
        val children: List<XmlChild>
    )
    private data class PropertyCounts(
        val core: Int,
        val extended: Int,
        val custom: Int,
        val bytesReduced: Long
    )
    private val predefinedEntities = setOf("lt", "gt", "amp", "apos", "quot")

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
        "Only relationship-linked package-level core, extended and custom properties are removed. " +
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
        maxBytes: Long = DEFAULT_MAX_INPUT_BYTES,
        parserFactory: () -> XmlPullParser = { Xml.newPullParser() }
    ): OfficeMetadataReport? {
        validateFile(input, maxBytes)
        if (!hasLocalZipSignature(input)) return null
        return try {
            ZipFile(input).use { archive -> inspectArchive(archive, input.length(), parserFactory) }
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
        maxBytes: Long = DEFAULT_MAX_INPUT_BYTES,
        parserFactory: () -> XmlPullParser = { Xml.newPullParser() }
    ): OfficeMetadataReport {
        validateFile(input, maxBytes)
        if (!hasLocalZipSignature(input)) {
            throw IOException("Selected file is not a supported Office Open XML document.")
        }
        ensureDistinctFiles(input, output)
        val parent = output.absoluteFile.parentFile
            ?: throw IOException("The output file has no parent directory.")
        if (!parent.isDirectory) throw IOException("The output directory does not exist.")

        val temporary = File.createTempFile(".privacage-office-", ".tmp", parent)
        try {
            val before = ZipFile(input).use { archive ->
                val inspection = inspectArchiveDetails(archive, input.length(), parserFactory)
                val metadataByName = inspection.metadataParts.associateBy {
                    partNameKey(it.entry.name)
                }
                ZipOutputStream(BufferedOutputStream(FileOutputStream(temporary))).use { destination ->
                    destination.setLevel(Deflater.DEFAULT_COMPRESSION)
                    for (entry in inspection.inventory.entries) {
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
                        val metadataPart = metadataByName[partNameKey(entry.name)]
                        if (metadataPart != null) {
                            val original = readEntryBytes(archive, entry, MAX_METADATA_XML_BYTES)
                            try {
                                parsePropertyPart(metadataPart.kind, original, parserFactory)
                                destination.write(replacementFor(metadataPart.kind))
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
                inspection.report
            }

            FileOutputStream(temporary, true).use { it.fd.sync() }
            if (temporary.length() !in 1..MAX_OUTPUT_BYTES) {
                throw IOException("Cleaned Office package exceeds the output size limit.")
            }
            val verification = inspectIfSupported(temporary, MAX_OUTPUT_BYTES, parserFactory)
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

    private fun inspectArchive(
        archive: ZipFile,
        inputBytes: Long,
        parserFactory: () -> XmlPullParser
    ): OfficeMetadataReport = inspectArchiveDetails(archive, inputBytes, parserFactory).report

    private fun inspectArchiveDetails(
        archive: ZipFile,
        inputBytes: Long,
        parserFactory: () -> XmlPullParser
    ): ArchiveInspection {
        val inventory = validateArchive(archive, inputBytes)
        rejectDigitalSignatures(inventory.entries)
        val contentTypesBytes = readRequiredPart(
            archive, inventory.entriesByPartName, CONTENT_TYPES_PATH, MAX_CONTENT_TYPES_BYTES
        )
        val relationshipsBytes = readRequiredPart(
            archive, inventory.entriesByPartName, ROOT_RELATIONSHIPS_PATH, MAX_METADATA_XML_BYTES
        )
        val contentTypesXml = try {
            parseXml(contentTypesBytes, CONTENT_TYPES_PATH, parserFactory)
        } finally {
            contentTypesBytes.fill(0)
        }
        val relationshipsXml = try {
            parseXml(relationshipsBytes, ROOT_RELATIONSHIPS_PATH, parserFactory)
        } finally {
            relationshipsBytes.fill(0)
        }

        val contentTypes = parseContentTypeMappings(contentTypesXml)
        val relationships = parsePackageRelationships(relationshipsXml)
        val mainPart = identifyMainPart(contentTypes, relationships, inventory.entriesByPartName)
        val metadataParts = discoverMetadataParts(relationships, contentTypes, inventory.entriesByPartName)
        val propertyCounts = readPropertyCounts(archive, metadataParts, parserFactory)
        val parsedPaths = mutableSetOf(
            partNameKey(CONTENT_TYPES_PATH),
            partNameKey(ROOT_RELATIONSHIPS_PATH)
        )
        metadataParts.forEach { parsedPaths += partNameKey(it.entry.name) }
        for (entry in inventory.entries) {
            if (!entry.isDirectory && partNameKey(entry.name) !in parsedPaths) {
                verifyEntry(archive, entry)
            }
        }

        val report = OfficeMetadataReport(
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
        return ArchiveInspection(inventory, metadataParts, report)
    }

    private fun parseContentTypeMappings(parsed: ParsedXml): ContentTypeMappings {
        if (parsed.rootName != "Types" || parsed.rootNamespace != CONTENT_TYPES_NAMESPACE) {
            throw IOException("Office package content types have an unsupported XML root.")
        }
        val defaults = LinkedHashMap<String, String>()
        val overrides = LinkedHashMap<String, String>()
        for (child in parsed.children) {
            if (child.namespace != CONTENT_TYPES_NAMESPACE) {
                throw IOException("Office content-type declarations use an unsupported namespace.")
            }
            when (child.name) {
                "Default" -> {
                    if (child.attributes.keys != setOf("Extension", "ContentType")) {
                        throw IOException("Office content-type default has missing or unsupported attributes.")
                    }
                    val extension = requiredAttribute(child, "Extension")
                    if (extension.length > 128 ||
                        extension.any {
                            it !in 'a'..'z' && it !in 'A'..'Z' && it !in '0'..'9' &&
                                it != '_' && it != '-'
                        }
                    ) {
                        throw IOException("Office content-type default has an invalid file extension.")
                    }
                    if (defaults.put(extension.lowercase(Locale.ROOT), validatedContentType(child)) != null) {
                        throw IOException("Office package contains duplicate content-type defaults.")
                    }
                }
                "Override" -> {
                    if (child.attributes.keys != setOf("PartName", "ContentType")) {
                        throw IOException("Office content-type override has missing or unsupported attributes.")
                    }
                    val partName = requiredAttribute(child, "PartName")
                    if (!partName.startsWith("/") || partName.startsWith("//")) {
                        throw IOException("Office content-type override must use an absolute package part name.")
                    }
                    val path = partName.substring(1)
                    validateEntryName(path)
                    if (path.endsWith("/")) {
                        throw IOException("Office content-type override cannot name a directory.")
                    }
                    if (overrides.put(partNameKey(path), validatedContentType(child)) != null) {
                        throw IOException("Office package contains duplicate case-equivalent content-type overrides.")
                    }
                }
                else -> throw IOException("Office package contains an unsupported content-type declaration.")
            }
        }
        return ContentTypeMappings(defaults, overrides)
    }

    private fun validatedContentType(child: XmlChild): String {
        val value = requiredAttribute(child, "ContentType")
        if (value.isBlank() || value.count { it == '/' } != 1 ||
            value.any { it.isWhitespace() || it.isISOControl() }
        ) {
            throw IOException("Office package contains an invalid MIME content type.")
        }
        return value
    }

    private fun requiredAttribute(child: XmlChild, name: String): String =
        child.attributes[name]?.takeIf { it.isNotBlank() }
            ?: throw IOException("Office package XML is missing the required " + name + " attribute.")

    private fun contentTypeFor(path: String, mappings: ContentTypeMappings): String? {
        mappings.overrides[partNameKey(path)]?.let { return it }
        val fileName = path.substringAfterLast('/')
        val separator = fileName.lastIndexOf('.')
        if (separator <= 0 || separator == fileName.lastIndex) return null
        return mappings.defaults[fileName.substring(separator + 1).lowercase(Locale.ROOT)]
    }

    private fun parsePackageRelationships(parsed: ParsedXml): List<PackageRelationship> {
        if (parsed.rootName != "Relationships" ||
            parsed.rootNamespace != PACKAGE_RELATIONSHIPS_NAMESPACE
        ) {
            throw IOException("Office package relationships have an unsupported XML root.")
        }
        val identifiers = HashSet<String>()
        return parsed.children.map { child ->
            if (child.name != "Relationship" || child.namespace != PACKAGE_RELATIONSHIPS_NAMESPACE) {
                throw IOException("Office package contains an unsupported root relationship element.")
            }
            val allowedAttributes = setOf("Id", "Type", "Target", "TargetMode")
            if (child.attributes.keys.any { it !in allowedAttributes } ||
                !child.attributes.keys.containsAll(setOf("Id", "Type", "Target"))
            ) {
                throw IOException("Office package relationship has missing or unsupported attributes.")
            }
            val id = requiredAttribute(child, "Id")
            if (id.any { it.isWhitespace() || it.isISOControl() } || !identifiers.add(id)) {
                throw IOException("Office package relationship identifiers are invalid or duplicated.")
            }
            val type = requiredAttribute(child, "Type")
            val typeUri = try {
                URI(type)
            } catch (exception: Exception) {
                throw IOException("Office package relationship type is not a valid URI.", exception)
            }
            if (!typeUri.isAbsolute) {
                throw IOException("Office package relationship type must be an absolute URI.")
            }
            val target = requiredAttribute(child, "Target")
            try {
                URI(target)
            } catch (exception: Exception) {
                throw IOException("Office package relationship target is not a valid URI reference.", exception)
            }
            val targetMode = child.attributes["TargetMode"].orEmpty()
            if (targetMode !in setOf("", "Internal", "External")) {
                throw IOException("Office package relationship has an unsupported TargetMode.")
            }
            PackageRelationship(id, type, target, targetMode)
        }
    }

    private fun identifyMainPart(
        contentTypes: ContentTypeMappings,
        relationships: List<PackageRelationship>,
        entries: Map<String, ZipEntry>
    ): MainPart {
        val officeRelationships = relationships.filter { it.type == OFFICE_DOCUMENT_RELATIONSHIP }
        if (officeRelationships.size != 1) {
            throw IOException("Office package must contain exactly one officeDocument relationship.")
        }
        val relationship = officeRelationships.single()
        if (relationship.targetMode == "External") {
            throw IOException("Office package main-document relationship must be internal.")
        }
        val targetKey = partNameKey(resolveInternalTarget(relationship.target))
        val matches = mainParts.filter { part ->
            val entry = entries[targetKey] ?: return@filter false
            if (entry.isDirectory || targetKey != partNameKey(part.path)) return@filter false
            contentTypeFor(entry.name, contentTypes)?.equals(part.contentType, ignoreCase = true) == true
        }
        if (matches.size != 1) {
            throw IOException("ZIP package is not a supported transitional DOCX, XLSX or PPTX document.")
        }
        return matches.single()
    }

    private fun discoverMetadataParts(
        relationships: List<PackageRelationship>,
        contentTypes: ContentTypeMappings,
        entries: Map<String, ZipEntry>
    ): List<MetadataPart> {
        val specifications = listOf(
            Triple(OfficePropertyKind.CORE, CORE_PROPERTIES_RELATIONSHIP, CORE_PROPERTIES_CONTENT_TYPE),
            Triple(OfficePropertyKind.EXTENDED, EXTENDED_PROPERTIES_RELATIONSHIP, EXTENDED_PROPERTIES_CONTENT_TYPE),
            Triple(OfficePropertyKind.CUSTOM, CUSTOM_PROPERTIES_RELATIONSHIP, CUSTOM_PROPERTIES_CONTENT_TYPE)
        )
        val discovered = ArrayList<MetadataPart>()
        val claimedNames = HashSet<String>()
        for ((kind, relationshipType, expectedContentType) in specifications) {
            val matchingRelationships = relationships.filter { it.type == relationshipType }
            if (matchingRelationships.size > 1) {
                throw IOException("Office package contains more than one relationship for a metadata property part.")
            }
            val typedEntries = entries.values.filter { entry ->
                !entry.isDirectory &&
                    contentTypeFor(entry.name, contentTypes)?.equals(expectedContentType, ignoreCase = true) == true
            }
            if (matchingRelationships.isEmpty()) {
                if (typedEntries.isNotEmpty()) {
                    throw IOException("Office package contains an unreferenced metadata property part.")
                }
                continue
            }
            val relationship = matchingRelationships.single()
            if (relationship.targetMode == "External") {
                throw IOException("Office metadata property relationships must target an internal package part.")
            }
            val targetKey = partNameKey(resolveInternalTarget(relationship.target))
            val entry = entries[targetKey]
                ?: throw IOException("Office metadata relationship targets a missing package part.")
            if (entry.isDirectory ||
                contentTypeFor(entry.name, contentTypes)?.equals(expectedContentType, ignoreCase = true) != true
            ) {
                throw IOException("Office metadata relationship target has an unexpected content type.")
            }
            if (typedEntries.size != 1 || partNameKey(typedEntries.single().name) != targetKey) {
                throw IOException("Office package has ambiguous or unreferenced metadata property parts.")
            }
            if (!claimedNames.add(targetKey)) {
                throw IOException("Office metadata relationships resolve to the same package part.")
            }
            discovered += MetadataPart(kind, entry)
        }
        return discovered
    }

    private fun resolveInternalTarget(target: String): String {
        val uri = try {
            URI(target)
        } catch (exception: Exception) {
            throw IOException("Office package contains an invalid internal relationship target.", exception)
        }
        if (uri.isAbsolute || uri.rawAuthority != null || uri.rawQuery != null ||
            uri.rawFragment != null || uri.rawPath.isNullOrBlank()
        ) {
            throw IOException("Office internal relationship target is not a package part path.")
        }
        val rawPath = uri.rawPath
        if (rawPath.contains('%')) {
            throw IOException("Percent-encoded internal relationship targets are not supported safely.")
        }
        val path = rawPath.removePrefix("/")
        if (path.isBlank() || path.startsWith("/")) {
            throw IOException("Office internal relationship target has an invalid package path.")
        }
        validateEntryName(path)
        if (path.endsWith("/")) {
            throw IOException("Office internal relationship target cannot name a directory.")
        }
        return path
    }

    private fun readPropertyCounts(
        archive: ZipFile,
        parts: List<MetadataPart>,
        parserFactory: () -> XmlPullParser
    ): PropertyCounts {
        var core = 0
        var extended = 0
        var custom = 0
        var bytesReduced = 0L
        for (part in parts) {
            val bytes = readEntryBytes(archive, part.entry, MAX_METADATA_XML_BYTES)
            try {
                val count = parsePropertyPart(part.kind, bytes, parserFactory)
                bytesReduced += (bytes.size - replacementFor(part.kind).size).coerceAtLeast(0).toLong()
                when (part.kind) {
                    OfficePropertyKind.CORE -> core = count
                    OfficePropertyKind.EXTENDED -> extended = count
                    OfficePropertyKind.CUSTOM -> custom = count
                }
            } finally {
                bytes.fill(0)
            }
        }
        return PropertyCounts(core, extended, custom, bytesReduced)
    }

    private fun readRequiredPart(
        archive: ZipFile,
        entries: Map<String, ZipEntry>,
        path: String,
        maxBytes: Int
    ): ByteArray {
        val entry = entries[partNameKey(path)]
            ?: throw IOException("Office package is missing " + path + ".")
        if (entry.isDirectory) throw IOException("Office package part is a directory: " + path)
        return readEntryBytes(archive, entry, maxBytes)
    }

    private fun parsePropertyPart(
        kind: OfficePropertyKind,
        bytes: ByteArray,
        parserFactory: () -> XmlPullParser
    ): Int {
        val parsed = parseXml(bytes, "Office metadata properties", parserFactory)
        val expected = when (kind) {
            OfficePropertyKind.CORE -> "coreProperties" to CORE_PROPERTIES_NAMESPACE
            OfficePropertyKind.EXTENDED -> "Properties" to EXTENDED_PROPERTIES_NAMESPACE
            OfficePropertyKind.CUSTOM -> "Properties" to CUSTOM_PROPERTIES_NAMESPACE
        }
        if (parsed.rootName != expected.first || parsed.rootNamespace != expected.second) {
            throw IOException("Office metadata part has an unexpected XML root.")
        }
        return parsed.children.size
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
        val entriesByPartName = LinkedHashMap<String, ZipEntry>(entries.size)
        val filePartNames = HashSet<String>(entries.size)
        var totalUncompressed = 0L
        for (entry in entries) {
            validateEntryName(entry.name)
            val key = partNameKey(entry.name, entry.isDirectory)
            if (entriesByPartName.containsKey(key)) {
                throw IOException("Office ZIP contains duplicate case-equivalent package part names.")
            }
            entriesByPartName[key] = entry
            if (!entry.isDirectory) filePartNames += key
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
                entry.size.toDouble() / entry.compressedSize.toDouble() > MAX_COMPRESSION_RATIO.toDouble()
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
        for (fileName in filePartNames) {
            var separator = fileName.lastIndexOf('/')
            while (separator > 0) {
                val parent = fileName.substring(0, separator)
                if (parent in filePartNames) {
                    throw IOException("Office ZIP contains a file used as a parent directory.")
                }
                separator = parent.lastIndexOf('/')
            }
        }
        return ArchiveInventory(entries, entriesByPartName)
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
        if (entries.any { partNameKey(it.name).startsWith("_xmlsignatures/") }) {
            throw IOException(
                "Digitally signed Office packages are not rewritten because metadata cleaning would invalidate their signatures."
            )
        }
    }

    private fun identifyMainPart(
        contentTypes: ParsedXml,
        relationships: ParsedXml,
        entries: Map<String, ZipEntry>
    ): MainPart {
        if (contentTypes.rootName != "Types" ||
            contentTypes.rootNamespace != CONTENT_TYPES_NAMESPACE
        ) {
            throw IOException("Office package content types have an unsupported XML root.")
        }
        if (relationships.rootName != "Relationships" ||
            relationships.rootNamespace != PACKAGE_RELATIONSHIPS_NAMESPACE
        ) {
            throw IOException("Office package relationships have an unsupported XML root.")
        }

        val officeRelationships = relationships.children.filter { child ->
            child.name == "Relationship" &&
                child.namespace == PACKAGE_RELATIONSHIPS_NAMESPACE &&
                child.attributes["Type"] == OFFICE_DOCUMENT_RELATIONSHIP
        }
        if (officeRelationships.size != 1) {
            throw IOException("Office package must contain exactly one internal officeDocument relationship.")
        }
        val officeRelationship = officeRelationships.single()
        val targetMode = officeRelationship.attributes["TargetMode"].orEmpty()
        if (targetMode.isNotEmpty() && targetMode != "Internal") {
            throw IOException("Office package main-document relationship must be internal.")
        }
        val target = officeRelationship.attributes["Target"].orEmpty().removePrefix("/")

        val matches = mainParts.filter { part ->
            val mainEntry = entries[part.path] ?: return@filter false
            if (mainEntry.isDirectory || target != part.path) return@filter false
            contentTypes.children.any { child ->
                child.name == "Override" &&
                    child.namespace == CONTENT_TYPES_NAMESPACE &&
                    child.attributes["PartName"] == "/" + part.path &&
                    child.attributes["ContentType"] == part.contentType
            }
        }
        if (matches.size != 1) {
            throw IOException("ZIP package is not a supported transitional DOCX, XLSX or PPTX document.")
        }
        return matches.single()
    }

    private fun readPropertyCounts(
        archive: ZipFile,
        entries: Map<String, ZipEntry>,
        parserFactory: () -> XmlPullParser
    ): PropertyCounts {
        fun count(path: String, replacement: ByteArray): Pair<Int, Long> {
            val entry = entries[path] ?: return 0 to 0L
            val bytes = readEntryBytes(archive, entry, MAX_METADATA_XML_BYTES)
            try {
                val count = parsePropertyPart(path, bytes, parserFactory)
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

    private fun parsePropertyPart(
        path: String,
        bytes: ByteArray,
        parserFactory: () -> XmlPullParser
    ): Int {
        val parsed = parseXml(bytes, path, parserFactory)
        val expected = when (path) {
            CORE_PROPERTIES_PATH -> "coreProperties" to CORE_PROPERTIES_NAMESPACE
            EXTENDED_PROPERTIES_PATH -> "Properties" to EXTENDED_PROPERTIES_NAMESPACE
            CUSTOM_PROPERTIES_PATH -> "Properties" to CUSTOM_PROPERTIES_NAMESPACE
            else -> throw IOException("Unsupported Office metadata part.")
        }
        if (parsed.rootName != expected.first || parsed.rootNamespace != expected.second) {
            throw IOException("Office metadata part has an unexpected XML root: " + path)
        }
        return parsed.children.size
    }

    /**
     * Android's JAXP DocumentBuilderFactory implementation does not support setAttribute()
     * and most security features. Use the platform XmlPullParser, reject DOCDECL tokens,
     * and reject every non-predefined entity reference.
     */
    /**
     * Android's JAXP DocumentBuilderFactory implementation does not support setAttribute()
     * and most security features. Use XmlPullParser, reject DTDs/entities, and bound parser work.
     */
    private fun parseXml(
        bytes: ByteArray,
        label: String,
        parserFactory: () -> XmlPullParser
    ): ParsedXml {
        if (bytes.isEmpty() || bytes.size > MAX_CONTENT_TYPES_BYTES) {
            throw IOException("Office XML part is empty or exceeds its parser size limit: " + label)
        }
        try {
            val parser = parserFactory()
            parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, true)
            try {
                parser.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false)
            } catch (_: Exception) {
                if (parser.getFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL)) {
                    throw IOException("Office XML parser cannot disable DTD processing.")
                }
            }
            if (parser.getFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL) ||
                parser.getFeature(XmlPullParser.FEATURE_VALIDATION)
            ) {
                throw IOException("Office XML parser has DTD or validation processing enabled.")
            }

            val children = ArrayList<XmlChild>()
            var rootName: String? = null
            var rootNamespace = ""
            var elementCount = 0
            var attributeCharacters = 0
            ByteArrayInputStream(bytes).use { input ->
                parser.setInput(input, null)
                while (true) {
                    when (parser.nextToken()) {
                        XmlPullParser.DOCDECL ->
                            throw IOException("Office XML document type declarations are prohibited.")
                        XmlPullParser.ENTITY_REF -> {
                            val entity = parser.name.orEmpty()
                            if (entity !in predefinedEntities && !entity.startsWith("#")) {
                                throw IOException("Office XML contains a non-predefined entity reference.")
                            }
                        }
                        XmlPullParser.START_TAG -> {
                            elementCount++
                            if (parser.depth > MAX_XML_DEPTH || elementCount > MAX_XML_ELEMENTS) {
                                throw IOException("Office XML exceeds the depth or element-count limit.")
                            }
                            if (parser.attributeCount > MAX_XML_ATTRIBUTES_PER_ELEMENT) {
                                throw IOException("Office XML element exceeds the attribute-count limit.")
                            }
                            for (index in 0 until parser.attributeCount) {
                                attributeCharacters += parser.getAttributeName(index).length
                                attributeCharacters += parser.getAttributeValue(index).length
                                if (attributeCharacters > MAX_XML_ATTRIBUTE_CHARS) {
                                    throw IOException("Office XML exceeds the aggregate attribute-text limit.")
                                }
                            }
                            if (parser.depth == 1) {
                                if (rootName != null) {
                                    throw IOException("Office XML contains multiple document roots.")
                                }
                                rootName = parser.name
                                rootNamespace = parser.namespace.orEmpty()
                            } else if (parser.depth == 2) {
                                val attributes = LinkedHashMap<String, String>()
                                for (index in 0 until parser.attributeCount) {
                                    attributes[parser.getAttributeName(index)] = parser.getAttributeValue(index)
                                }
                                children += XmlChild(
                                    name = parser.name ?: throw IOException("Office XML has an unnamed element."),
                                    namespace = parser.namespace.orEmpty(),
                                    attributes = attributes
                                )
                            }
                        }
                        XmlPullParser.END_DOCUMENT -> break
                    }
                }
            }
            return ParsedXml(
                rootName = rootName ?: throw IOException("Office XML has no document root."),
                rootNamespace = rootNamespace,
                children = children
            )
        } catch (exception: IOException) {
            throw exception
        } catch (exception: Exception) {
            throw IOException(
                "Office XML part is malformed or contains prohibited DTD/entity content: " + label,
                exception
            )
        }
    }

    private fun partNameKey(name: String, isDirectory: Boolean = false): String =
        (if (isDirectory) name.removeSuffix("/") else name).lowercase(Locale.ROOT)

    private fun replacementFor(kind: OfficePropertyKind): ByteArray = when (kind) {
        OfficePropertyKind.CORE -> CORE_PROPERTIES_EMPTY_XML
        OfficePropertyKind.EXTENDED -> EXTENDED_PROPERTIES_EMPTY_XML
        OfficePropertyKind.CUSTOM -> CUSTOM_PROPERTIES_EMPTY_XML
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
