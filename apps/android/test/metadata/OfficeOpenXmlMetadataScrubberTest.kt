package org.privacage.android

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kxml2.io.KXmlParser
import org.xmlpull.v1.XmlPullParser
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class OfficeOpenXmlMetadataScrubberTest {
    private val contentTypesNamespace =
        "http://schemas.openxmlformats.org/package/2006/content-types"
    private val relationshipsNamespace =
        "http://schemas.openxmlformats.org/package/2006/relationships"
    private val coreNamespace =
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    private val extendedNamespace =
        "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
    private val customNamespace =
        "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"

    private data class Fixture(val format: String, val mainPath: String, val contentType: String)

    private val fixtures = listOf(
        Fixture(
            "docx",
            "word/document.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        ),
        Fixture(
            "xlsx",
            "xl/workbook.xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        ),
        Fixture(
            "pptx",
            "ppt/presentation.xml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        )
    )

    @Test
    fun inspectsCoreExtendedAndCustomPropertiesForAllSupportedOfficeFormats() {
        fixtures.forEach { fixture ->
            val input = packageFile(fixture)
            try {
                val report = inspect(input)
                assertNotNull(report)
                assertEquals(fixture.format, report!!.format)
                assertEquals(2, report.corePropertiesRemoved)
                assertEquals(2, report.extendedPropertiesRemoved)
                assertEquals(1, report.customPropertiesRemoved)
                assertEquals(5, report.metadataEntriesRemoved)
                assertEquals(input.length(), report.inputBytes)
                assertEquals(input.length(), report.outputBytes)
            } finally {
                input.delete()
            }
        }
    }

    @Test
    fun scrubRemovesOnlyPackagePropertyElementsAndPreservesDocumentParts() {
        fixtures.forEach { fixture ->
            val input = packageFile(fixture)
            val output = File.createTempFile("pcage-office-output-", "." + fixture.format)
            try {
                val beforeMain = readEntry(input, fixture.mainPath)
                val beforeMedia = readEntry(input, "word/media/picture.bin")
                val removed = scrub(input, output)
                val verification = inspect(output)

                assertEquals(5, removed.metadataEntriesRemoved)
                assertEquals(0, verification!!.metadataEntriesRemoved)
                assertEquals(fixture.format, verification.format)
                assertEquals(beforeMain.toList(), readEntry(output, fixture.mainPath).toList())
                assertEquals(beforeMedia.toList(), readEntry(output, "word/media/picture.bin").toList())
                assertEquals(removed.zipEntryCount, removed.normalizedTimestampEntries)
                assertTrue(output.length() > 0L)
                assertFalse(input.readBytes().contentEquals(output.readBytes()))
            } finally {
                input.delete()
                output.delete()
            }
        }
    }

    @Test
    fun outputDoesNotRetainTheOriginalPropertyValues() {
        val input = packageFile(fixtures.first())
        val output = File.createTempFile("pcage-office-output-", ".docx")
        try {
            scrub(input, output)
            ZipFile(output).use { archive ->
                listOf("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml").forEach { path ->
                    val entry = archive.getEntry(path)
                    assertNotNull(entry)
                    val content = archive.getInputStream(entry).bufferedReader().use { it.readText() }
                    assertFalse(content.contains("Sensitive Author"))
                    assertFalse(content.contains("Private Project"))
                    assertFalse(content.contains("Acme Internal"))
                }
            }
        } finally {
            input.delete()
            output.delete()
        }
    }

    @Test
    fun normalizesZipEntryTimesAndKeepsPackageRelationships() {
        val fixture = fixtures[1]
        val input = packageFile(fixture)
        val output = File.createTempFile("pcage-office-output-", ".xlsx")
        try {
            scrub(input, output)
            ZipFile(output).use { archive ->
                assertEquals(0L, archive.getEntry(fixture.mainPath).time)
                assertNotNull(archive.getEntry("_rels/.rels"))
                assertNotNull(archive.getEntry("[Content_Types].xml"))
            }
        } finally {
            input.delete()
            output.delete()
        }
    }

    @Test
    fun nonZipImageReturnsNullSoTheImageParserCanHandleIt() {
        val input = File.createTempFile("pcage-office-not-zip-", ".jpg")
        try {
            input.writeBytes(byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 0xd9.toByte()))
            assertNull(inspect(input))
        } finally {
            input.delete()
        }
    }

    @Test
    fun unsupportedZipArchiveIsRejectedInsteadOfTreatedAsAnImage() {
        val input = File.createTempFile("pcage-office-unsupported-", ".zip")
        writeZip(input, listOf("readme.txt" to "not an Office document"))
        try {
            assertThrows(IOException::class.java) {
                inspect(input)
            }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsUnsafePackagePaths() {
        val input = packageFile(fixtures.first(), extraEntries = listOf("../outside.txt" to "escape"))
        try {
            assertThrows(IOException::class.java) {
                inspect(input)
            }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsMalformedPropertyXmlAndPreservesAnExistingOutput() {
        val input = packageFile(
            fixtures.first(),
            coreXml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\"><dc:title>broken"
        )
        val output = File.createTempFile("pcage-office-existing-", ".docx")
        val sentinel = "existing output must survive".toByteArray(StandardCharsets.UTF_8)
        try {
            output.writeBytes(sentinel)
            assertThrows(IOException::class.java) {
                scrub(input, output)
            }
            assertEquals(sentinel.toList(), output.readBytes().toList())
        } finally {
            input.delete()
            output.delete()
        }
    }

    @Test
    fun rejectsDoctypeAndExternalEntityMetadata() {
        val xml = (
            "<!DOCTYPE x [<!ENTITY leak SYSTEM \"file:///private/secret\">]>" +
                "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\">&leak;</cp:coreProperties>"
            )
        val input = packageFile(fixtures.first(), coreXml = xml)
        try {
            assertThrows(IOException::class.java) {
                inspect(input)
            }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsWrongMetadataNamespaceAndMacroEnabledPackages() {
        val wrongNamespace = packageFile(
            fixtures.first(),
            coreXml = "<coreProperties xmlns=\"urn:wrong\"><title>Private</title></coreProperties>"
        )
        val macroEnabled = packageFile(
            fixtures.first(),
            mainContentType = "application/vnd.ms-word.document.macroEnabled.main+xml"
        )
        try {
            assertThrows(IOException::class.java) {
                inspect(wrongNamespace)
            }
            assertThrows(IOException::class.java) {
                inspect(macroEnabled)
            }
        } finally {
            wrongNamespace.delete()
            macroEnabled.delete()
        }
    }

    @Test
    fun rejectsDigitallySignedPackagesBeforeWritingOutput() {
        val input = packageFile(
            fixtures.first(),
            extraEntries = listOf("_xmlsignatures/sig1.xml" to "<Signature/>")
        )
        val output = File.createTempFile("pcage-office-signed-", ".docx")
        try {
            assertThrows(IOException::class.java) {
                scrub(input, output)
            }
            assertEquals(0L, output.length())
        } finally {
            input.delete()
            output.delete()
        }
    }

    @Test
    fun rejectsOversizedInputAndSameInputOutput() {
        val input = packageFile(fixtures.first())
        try {
            assertThrows(IOException::class.java) {
                inspect(input, 16L)
            }
            assertThrows(IOException::class.java) {
                scrub(input, input)
            }
        } finally {
            input.delete()
        }
    }

    @Test
    fun emptyPropertyPartsAreReportedWithoutInventingRemovedMetadata() {
        val input = packageFile(
            fixtures.first(),
            coreXml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\"/>",
            extendedXml = "<Properties xmlns=\"" + extendedNamespace + "\"/>",
            customXml = "<Properties xmlns=\"" + customNamespace + "\"/>"
        )
        try {
            val report = inspect(input)
            assertNotNull(report)
            assertEquals(0, report!!.metadataEntriesRemoved)
            assertEquals(0L, report.metadataBytesRemoved)
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsExcessiveCompressionRatioAndEntryCount() {
        val compressed = File.createTempFile("pcage-office-ratio-", ".docx")
        val manyEntries = File.createTempFile("pcage-office-count-", ".docx")
        try {
            val fixture = fixtures.first()
            val repeated = "A".repeat(1_000_000)
            writeOfficeZip(compressed, fixture, extraEntries = listOf("word/large.xml" to repeated))
            writeOfficeZip(
                manyEntries,
                fixture,
                extraEntries = (0..OfficeOpenXmlMetadataScrubber.MAX_ENTRIES).map { index ->
                    "word/extra/" + index + ".xml" to "x"
                }
            )
            assertThrows(IOException::class.java) {
                inspect(compressed)
            }
            assertThrows(IOException::class.java) {
                inspect(manyEntries)
            }
        } finally {
            compressed.delete()
            manyEntries.delete()
        }
    }

    @Test
    fun resolvesAndScrubsRelationshipTargetedPropertiesAtNonDefaultCaseInsensitivePaths() {
        val fixture = fixtures.first()
        val input = packageFile(
            fixture,
            mainPath = "Private/MAIN-DOCUMENT.XML",
            mainTarget = "/private/main-document.xml",
            corePath = "Private/CORE-PROPERTIES.XML",
            extendedPath = "Private/APP-PROPERTIES.XML",
            customPath = "Private/CUSTOM-PROPERTIES.XML"
        )
        val output = File.createTempFile("pcage-office-relocated-", ".docx")
        try {
            val inspected = inspect(input)
            assertNotNull(inspected)
            assertEquals(5, inspected!!.metadataEntriesRemoved)
            assertEquals(2, inspected.corePropertiesRemoved)
            assertEquals(2, inspected.extendedPropertiesRemoved)
            assertEquals(1, inspected.customPropertiesRemoved)

            scrub(input, output)
            val verification = inspect(output)
            assertNotNull(verification)
            assertEquals(0, verification!!.metadataEntriesRemoved)
            assertFalse(
                String(readEntry(output, "Private/CORE-PROPERTIES.XML"), StandardCharsets.UTF_8)
                    .contains("Sensitive Author")
            )
            assertFalse(
                String(readEntry(output, "Private/APP-PROPERTIES.XML"), StandardCharsets.UTF_8)
                    .contains("Acme Internal")
            )
            assertFalse(
                String(readEntry(output, "Private/CUSTOM-PROPERTIES.XML"), StandardCharsets.UTF_8)
                    .contains("InternalCode")
            )
            assertTrue(
                String(readEntry(output, "Private/MAIN-DOCUMENT.XML"), StandardCharsets.UTF_8)
                    .contains("Preserve this content.")
            )
        } finally {
            input.delete()
            output.delete()
        }
    }

    @Test
    fun acceptsCorePropertiesUsingAValidDefaultXmlContentType() {
        val fixture = fixtures.first()
        val contentTypes =
            "<Types xmlns=\"" + contentTypesNamespace + "\">" +
                "<Default Extension=\"xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>" +
                "<Override PartName=\"/" + fixture.mainPath + "\" ContentType=\"" + fixture.contentType + "\"/>" +
                "<Override PartName=\"/docProps/app.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>" +
                "<Override PartName=\"/docProps/custom.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.custom-properties+xml\"/>" +
                "</Types>"
        val input = packageFile(fixture, contentTypesOverride = contentTypes)
        try {
            val report = inspect(input)
            assertNotNull(report)
            assertEquals(2, report!!.corePropertiesRemoved)
            assertEquals(5, report.metadataEntriesRemoved)
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsContentTypeOverridesForMissingPackageParts() {
        val fixture = fixtures.first()
        val contentTypes = contentTypesXml(
            fixture,
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "</Types>",
            "<Override PartName=\"/missing/part.xml\" ContentType=\"application/xml\"/></Types>"
        )
        val input = packageFile(fixture, contentTypesOverride = contentTypes)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun keepsNonAsciiPartNameCharactersDistinctDuringOpcCaseFolding() {
        val input = packageFile(
            fixtures.first(),
            corePath = "Private/Äuthor.xml",
            extraEntries = listOf("private/äuthor.xml" to "unrelated package part")
        )
        try {
            val report = inspect(input)
            assertNotNull(report)
            assertEquals(2, report!!.corePropertiesRemoved)
            assertEquals(5, report.metadataEntriesRemoved)
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsPartNamesThatDifferOnlyByCase() {
        val input = packageFile(
            fixtures.first(),
            extraEntries = listOf("DOCPROPS/CORE.XML" to "<duplicate/>")
        )
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsAFileThatIsAlsoUsedAsAParentDirectory() {
        val input = packageFile(
            fixtures.first(),
            extraEntries = listOf("word" to "not a directory")
        )
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsDuplicateRelationshipIdentifiersBeforeFollowingTargets() {
        val fixture = fixtures.first()
        val relationships = relationshipXml(
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "</Relationships>",
            "<Relationship Id=\"rId1\" Type=\"https://example.test/duplicate\" Target=\"unused.xml\"/>" +
                "</Relationships>"
        )
        val input = packageFile(fixture, relationshipsOverride = relationships)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsMultipleRelationshipsForOneMetadataKind() {
        val fixture = fixtures.first()
        val relationships = relationshipXml(
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "</Relationships>",
            "<Relationship Id=\"rId5\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" " +
                "Target=\"docProps/core.xml\"/></Relationships>"
        )
        val input = packageFile(fixture, relationshipsOverride = relationships)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsExternalMetadataRelationships() {
        val fixture = fixtures.first()
        val relationships = relationshipXml(
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "Target=\"docProps/core.xml\"/>",
            "TargetMode=\"External\" Target=\"https://example.test/core.xml\"/>"
        )
        val input = packageFile(fixture, relationshipsOverride = relationships)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsTraversalInInternalMetadataRelationshipTargets() {
        val fixture = fixtures.first()
        val relationships = relationshipXml(
            fixture.mainPath,
            "../docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        )
        val input = packageFile(fixture, relationshipsOverride = relationships)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsPropertyPartsThatAreNotLinkedFromThePackageRelationships() {
        val fixture = fixtures.first()
        val relationships = relationshipXml(
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "<Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties\" " +
                "Target=\"docProps/custom.xml\"/>",
            ""
        )
        val input = packageFile(fixture, relationshipsOverride = relationships)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsMetadataRelationshipTargetsWithMismatchedContentTypes() {
        val fixture = fixtures.first()
        val contentTypes = contentTypesXml(
            fixture,
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "application/vnd.openxmlformats-package.core-properties+xml",
            "application/xml"
        )
        val input = packageFile(fixture, contentTypesOverride = contentTypes)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsDuplicateCaseEquivalentContentTypeOverrides() {
        val fixture = fixtures.first()
        val contentTypes = contentTypesXml(
            fixture,
            fixture.mainPath,
            "docProps/core.xml",
            "docProps/app.xml",
            "docProps/custom.xml"
        ).replace(
            "</Types>",
            "<Override PartName=\"/DOCPROPS/CORE.XML\" " +
                "ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/></Types>"
        )
        val input = packageFile(fixture, contentTypesOverride = contentTypes)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsDeeplyNestedOfficePropertyXml() {
        val fixture = fixtures.first()
        val nested = "<x>".repeat(65) + "</x>".repeat(65)
        val xml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\">" +
            nested + "</cp:coreProperties>"
        val input = packageFile(fixture, coreXml = xml)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsOfficePropertyXmlWithTooManyElements() {
        val fixture = fixtures.first()
        val xml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\">" +
            "<x/>".repeat(8_192) + "</cp:coreProperties>"
        val input = packageFile(fixture, coreXml = xml)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsOfficePropertyXmlWithTooManyAttributes() {
        val fixture = fixtures.first()
        val attributes = (0..64).joinToString(" ") { "a" + it + "=\"x\"" }
        val xml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\" " +
            attributes + "/>"
        val input = packageFile(fixture, coreXml = xml)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    @Test
    fun rejectsOfficePropertyXmlWithExcessiveAggregateAttributeText() {
        val fixture = fixtures.first()
        val xml = "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\" note=\"" +
            "x".repeat(16_385) + "\"/>"
        val input = packageFile(fixture, coreXml = xml)
        try {
            assertThrows(IOException::class.java) { inspect(input) }
        } finally {
            input.delete()
        }
    }

    private fun parser(): XmlPullParser = KXmlParser()

    private fun inspect(
        input: File,
        maxBytes: Long = OfficeOpenXmlMetadataScrubber.DEFAULT_MAX_INPUT_BYTES
    ): OfficeMetadataReport? =
        OfficeOpenXmlMetadataScrubber.inspectIfSupported(input, maxBytes) { parser() }

    private fun scrub(
        input: File,
        output: File,
        maxBytes: Long = OfficeOpenXmlMetadataScrubber.DEFAULT_MAX_INPUT_BYTES
    ): OfficeMetadataReport =
        OfficeOpenXmlMetadataScrubber.scrub(input, output, maxBytes) { parser() }

    @Test
    fun acceptsPredefinedXmlEntityReferencesWithoutEnablingDtdProcessing() {
        val input = packageFile(
            fixtures.first(),
            coreXml = (
                "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">" +
                    "<dc:title>Research &amp; Development</dc:title></cp:coreProperties>"
            )
        )
        try {
            val report = inspect(input)
            assertNotNull(report)
            assertEquals(1, report!!.corePropertiesRemoved)
        } finally {
            input.delete()
        }
    }

    private fun relationshipXml(
        mainPath: String,
        corePath: String,
        extendedPath: String,
        customPath: String,
        mainTarget: String = mainPath
    ): String =
        "<Relationships xmlns=\"" + relationshipsNamespace + "\">" +
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" " +
            "Target=\"" + mainTarget + "\"/>" +
            "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" " +
            "Target=\"" + corePath + "\"/>" +
            "<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties\" " +
            "Target=\"" + extendedPath + "\"/>" +
            "<Relationship Id=\"rId4\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties\" " +
            "Target=\"" + customPath + "\"/>" +
            "</Relationships>"

    private fun contentTypesXml(
        fixture: Fixture,
        mainPath: String,
        corePath: String,
        extendedPath: String,
        customPath: String,
        mainContentType: String = fixture.contentType
    ): String =
        "<Types xmlns=\"" + contentTypesNamespace + "\">" +
            "<Override PartName=\"/" + mainPath + "\" ContentType=\"" + mainContentType + "\"/>" +
            "<Override PartName=\"/" + corePath + "\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>" +
            "<Override PartName=\"/" + extendedPath + "\" ContentType=\"application/vnd.openxmlformats-officedocument.extended-properties+xml\"/>" +
            "<Override PartName=\"/" + customPath + "\" ContentType=\"application/vnd.openxmlformats-officedocument.custom-properties+xml\"/>" +
            "</Types>"

    private fun packageFile(
        fixture: Fixture,
        coreXml: String = (
            "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">" +
                "<dc:creator>Sensitive Author</dc:creator><dc:title>Private Project</dc:title></cp:coreProperties>"
            ),
        extendedXml: String = (
            "<Properties xmlns=\"" + extendedNamespace + "\"><Company>Acme Internal</Company>" +
                "<Manager>Sensitive Author</Manager></Properties>"
            ),
        customXml: String = (
            "<Properties xmlns=\"" + customNamespace + "\"><property name=\"InternalCode\"/>" +
                "</Properties>"
            ),
        extraEntries: List<Pair<String, String>> = emptyList(),
        mainContentType: String = fixture.contentType,
        mainPath: String = fixture.mainPath,
        corePath: String = "docProps/core.xml",
        extendedPath: String = "docProps/app.xml",
        customPath: String = "docProps/custom.xml",
        mainTarget: String = mainPath,
        relationshipsOverride: String? = null,
        contentTypesOverride: String? = null
    ): File {
        val file = File.createTempFile("pcage-office-fixture-", "." + fixture.format)
        writeOfficeZip(
            file = file,
            fixture = fixture,
            coreXml = coreXml,
            extendedXml = extendedXml,
            customXml = customXml,
            extraEntries = extraEntries,
            mainContentType = mainContentType,
            mainPath = mainPath,
            corePath = corePath,
            extendedPath = extendedPath,
            customPath = customPath,
            mainTarget = mainTarget,
            relationshipsOverride = relationshipsOverride,
            contentTypesOverride = contentTypesOverride
        )
        return file
    }

    private fun writeOfficeZip(
        file: File,
        fixture: Fixture,
        coreXml: String = (
            "<cp:coreProperties xmlns:cp=\"" + coreNamespace + "\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\">" +
                "<dc:creator>Sensitive Author</dc:creator><dc:title>Private Project</dc:title></cp:coreProperties>"
            ),
        extendedXml: String = (
            "<Properties xmlns=\"" + extendedNamespace + "\"><Company>Acme Internal</Company>" +
                "<Manager>Sensitive Author</Manager></Properties>"
            ),
        customXml: String = (
            "<Properties xmlns=\"" + customNamespace + "\"><property name=\"InternalCode\"/>" +
                "</Properties>"
            ),
        extraEntries: List<Pair<String, String>> = emptyList(),
        mainContentType: String = fixture.contentType,
        mainPath: String = fixture.mainPath,
        corePath: String = "docProps/core.xml",
        extendedPath: String = "docProps/app.xml",
        customPath: String = "docProps/custom.xml",
        mainTarget: String = mainPath,
        relationshipsOverride: String? = null,
        contentTypesOverride: String? = null
    ) {
        val relationships = relationshipsOverride ?: relationshipXml(
            mainPath, corePath, extendedPath, customPath, mainTarget
        )
        val contentTypes = contentTypesOverride ?: contentTypesXml(
            fixture, mainPath, corePath, extendedPath, customPath, mainContentType
        )
        ZipOutputStream(FileOutputStream(file)).use { zip ->
            put(zip, "[Content_Types].xml", contentTypes)
            put(zip, "_rels/.rels", relationships)
            put(zip, mainPath, "<document><body>Preserve this content.</body></document>")
            put(zip, corePath, coreXml)
            put(zip, extendedPath, extendedXml)
            put(zip, customPath, customXml)
            put(zip, "word/media/picture.bin", "preserve-binary-media")
            extraEntries.forEach { (name, value) -> put(zip, name, value) }
        }
    }

    private fun writeZip(file: File, entries: List<Pair<String, String>>) {
        ZipOutputStream(FileOutputStream(file)).use { zip ->
            entries.forEach { (name, value) -> put(zip, name, value) }
        }
    }

    private fun put(zip: ZipOutputStream, name: String, value: String) {
        val entry = ZipEntry(name).apply { time = 1_700_000_000_000L }
        zip.putNextEntry(entry)
        zip.write(value.toByteArray(StandardCharsets.UTF_8))
        zip.closeEntry()
    }

    private fun readEntry(file: File, name: String): ByteArray =
        ZipFile(file).use { archive ->
            val entry = archive.getEntry(name) ?: throw AssertionError("Missing ZIP entry " + name)
            archive.getInputStream(entry).use { it.readBytes() }
        }
}
