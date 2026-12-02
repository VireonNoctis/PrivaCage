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
        mainContentType: String = fixture.contentType
    ): File {
        val file = File.createTempFile("pcage-office-fixture-", "." + fixture.format)
        writeOfficeZip(file, fixture, coreXml, extendedXml, customXml, extraEntries, mainContentType)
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
        mainContentType: String = fixture.contentType
    ) {
        ZipOutputStream(FileOutputStream(file)).use { zip ->
            put(
                zip,
                "[Content_Types].xml",
                "<Types xmlns=\"" + contentTypesNamespace + "\">" +
                    "<Override PartName=\"/" + fixture.mainPath + "\" ContentType=\"" +
                    mainContentType + "\"/></Types>"
            )
            put(
                zip,
                "_rels/.rels",
                "<Relationships xmlns=\"" + relationshipsNamespace + "\">" +
                    "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" " +
                    "Target=\"" + fixture.mainPath + "\"/></Relationships>"
            )
            put(zip, fixture.mainPath, "<document><body>Preserve this content.</body></document>")
            put(zip, "docProps/core.xml", coreXml)
            put(zip, "docProps/app.xml", extendedXml)
            put(zip, "docProps/custom.xml", customXml)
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
