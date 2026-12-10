package com.mask3d.trojanscanner

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.Buffer
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.channels.FileChannel
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.Inflater

/**
 * Tolerant, zero-write Raw ZIP & BadPack forensic reader for Android APKs.
 *
 * Bypasses Android 14+ ZipPathValidator crashes on poisoned ZIP paths (e.g.
 * "/AndroidManifest.xml///.png"), detects BadPack header manipulations (fake
 * encryption flags, unsupported compression methods, LFH/CD mismatches, root
 * manifest collisions, tampered STORED sizes), and still extracts real entries
 * (AndroidManifest.xml, classes*.dex, assets/, signing certificates) cleanly.
 */
object RawApkZipReader {

    private const val SIG_LFH = 0x04034B50
    private const val SIG_CD = 0x02014B50
    private const val SIG_EOCD = 0x06054B50
    private const val APK_SIG_BLOCK_MAGIC = "APK Sig Block 42"
    private const val APK_V2_SCHEME_ID = 0x7109871A
    private const val APK_V3_SCHEME_ID = -262969152 // 0xF05368C0
    private const val MAX_CD_READ_BYTES = 32 * 1024 * 1024
    private const val MAX_SIG_BLOCK_BYTES = 2 * 1024 * 1024

    data class RawEntry(
        val name: String,
        val isDirectory: Boolean,
        val cdMethod: Int,
        val cdFlags: Int,
        val compSize: Long,
        val uncompSize: Long,
        val lfhOffset: Long,
        val dataOffset: Long
    )

    data class ParsedArchive(
        val validZip: Boolean,
        val isZip64: Boolean,
        val cdOffset: Long,
        val entries: List<RawEntry>,
        val badPackFindings: List<String>
    )

    data class ApkCertCheck(
        val hasAospTestKey: Boolean,
        val hasAndroidDebugCert: Boolean
    )

    fun parse(channel: FileChannel): ParsedArchive {
        val fileSize = try {
            channel.size()
        } catch (_: Exception) {
            return ParsedArchive(false, false, -1L, emptyList(), emptyList())
        }
        if (fileSize < 22L) {
            return ParsedArchive(false, false, -1L, emptyList(), emptyList())
        }

        val eocd = findEocd(channel, fileSize)
            ?: return ParsedArchive(false, false, -1L, emptyList(), emptyList())

        val cdOffset = eocd.cdOffset
        val cdSize = eocd.cdSize
        if (cdOffset == 0xFFFFFFFFL || cdSize == 0xFFFFFFFFL) {
            return ParsedArchive(true, true, -1L, emptyList(), emptyList())
        }

        val badPackReasons = mutableListOf<String>()
        if (cdOffset < 0L || cdSize <= 0L || cdOffset + cdSize > fileSize) {
            badPackReasons.add("Tampered ZIP Central Directory bounds (BadPack archive corruption)")
            return ParsedArchive(true, false, cdOffset, emptyList(), badPackReasons)
        }

        val safeCdSize = minOf(cdSize, MAX_CD_READ_BYTES.toLong()).toInt()
        val cdBytes = readAt(channel, cdOffset, safeCdSize)
        if (cdBytes.size < 46) {
            return ParsedArchive(false, false, cdOffset, emptyList(), badPackReasons)
        }

        val cdBuf = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
        val entries = mutableListOf<RawEntry>()
        var pos = 0
        var manifestFileCount = 0
        var seenPoisonedPath = false
        var seenDecoyCritical = false
        var seenBadMethod = false
        var seenFakeEncrypt = false
        var seenLfhMismatch = false
        var seenStoreSizeTamper = false
        var entryIndex = 0

        while (pos + 46 <= cdBytes.size) {
            val sig = cdBuf.getInt(pos)
            if (sig != SIG_CD) break

            val cdFlags = cdBuf.getShort(pos + 8).toInt() and 0xFFFF
            val cdMethod = cdBuf.getShort(pos + 10).toInt() and 0xFFFF
            val compSize = cdBuf.getInt(pos + 20).toLong() and 0xFFFFFFFFL
            val uncompSize = cdBuf.getInt(pos + 24).toLong() and 0xFFFFFFFFL
            val nameLen = cdBuf.getShort(pos + 28).toInt() and 0xFFFF
            val extraLen = cdBuf.getShort(pos + 30).toInt() and 0xFFFF
            val commentLen = cdBuf.getShort(pos + 32).toInt() and 0xFFFF
            val lfhOffset = cdBuf.getInt(pos + 42).toLong() and 0xFFFFFFFFL

            val nameStart = pos + 46
            val nameEnd = nameStart + nameLen
            if (nameEnd > cdBytes.size) break

            val name = String(cdBytes, nameStart, nameLen, Charsets.UTF_8)
            pos = nameEnd + extraLen + commentLen
            entryIndex++

            val nameLower = name.lowercase(Locale.US)
            val isDir = name.endsWith("/")
            val entryZip64 = compSize == 0xFFFFFFFFL || uncompSize == 0xFFFFFFFFL || lfhOffset == 0xFFFFFFFFL

            // Check 1: Poisoned ZIP entry path (Android 14+ ZipPathValidator evasion)
            val hasCtrlChar = name.any { it.code < 32 }
            val hasTraversal = name == ".." || name.startsWith("../") || name.contains("/../") || name.endsWith("/..")
            val hasLeadingSlash = name.startsWith('/') || name.startsWith('\\')
            if ((hasLeadingSlash || hasTraversal || hasCtrlChar) && !seenPoisonedPath) {
                seenPoisonedPath = true
                badPackReasons.add("BadPack evasion: poisoned ZIP entry path ($name) designed to crash Android scanners")
            }

            // Check 2: Root-level decoy / collision on critical APK files (does NOT flag assets/templates/AndroidManifest.xml)
            val strippedRoot = nameLower.trimStart('/')
            val isCriticalDecoy =
                nameLower == "androidmanifest.xml/" ||
                    nameLower == "classes.dex/" ||
                    nameLower == "resources.arsc/" ||
                    (strippedRoot.startsWith("androidmanifest.xml") && nameLower != "androidmanifest.xml")
            if (isCriticalDecoy && !seenDecoyCritical) {
                seenDecoyCritical = true
                badPackReasons.add("BadPack evasion: tampered or decoy critical APK entry ($name)")
            }

            if (name == "AndroidManifest.xml" && !isDir) {
                manifestFileCount++
            }

            // Check 3: Fake ZIP password-encryption bit (Bit 0 = 0x0001)
            if ((cdFlags and 0x0001) != 0 && !seenFakeEncrypt) {
                seenFakeEncrypt = true
                badPackReasons.add("BadPack evasion: fake ZIP encryption flag set on $name")
            }

            // Check 4: Unsupported ZIP compression method (Android ONLY uses 0=STORE or 8=DEFLATE)
            if (cdMethod != 0 && cdMethod != 8 && !isDir && !seenBadMethod) {
                seenBadMethod = true
                badPackReasons.add("BadPack evasion: unsupported ZIP compression method ($cdMethod) on $name")
            }

            // Check 5: Unit 42 BadPack Variant 1 (STORED entry with mismatched comp_size vs uncomp_size)
            if (cdMethod == 0 && !isDir && !entryZip64 && uncompSize > 0L && compSize != uncompSize && !seenStoreSizeTamper) {
                seenStoreSizeTamper = true
                badPackReasons.add("BadPack evasion: tampered STORED entry size mismatch on $name")
            }

            // Check 6: Inspect Local File Header on critical, large asset, signature, or early entries
            val isCriticalEntry = name == "AndroidManifest.xml" ||
                name == "resources.arsc" ||
                (nameLower.startsWith("classes") && nameLower.endsWith(".dex"))
            val isSignatureEntry = nameLower.startsWith("meta-inf/") &&
                (nameLower.endsWith(".rsa") || nameLower.endsWith(".dsa") || nameLower.endsWith(".ec"))
            val isLargeAsset = nameLower.startsWith("assets/") && (uncompSize >= 32_768L || compSize >= 32_768L)
            val shouldInspectLfh = isCriticalEntry || isSignatureEntry || isLargeAsset || entryIndex <= 40 ||
                hasLeadingSlash || hasTraversal || isCriticalDecoy

            var dataOffset = -1L
            if (shouldInspectLfh && !entryZip64 && lfhOffset >= 0L && lfhOffset + 30L <= fileSize) {
                val lfh = readAt(channel, lfhOffset, 30)
                if (lfh.size == 30) {
                    val lfhBuf = ByteBuffer.wrap(lfh).order(ByteOrder.LITTLE_ENDIAN)
                    if (lfhBuf.getInt(0) == SIG_LFH) {
                        val lfhFlags = lfhBuf.getShort(6).toInt() and 0xFFFF
                        val lfhMethod = lfhBuf.getShort(8).toInt() and 0xFFFF
                        val lfhComp = lfhBuf.getInt(18).toLong() and 0xFFFFFFFFL
                        val lfhNameLen = lfhBuf.getShort(26).toInt() and 0xFFFF
                        val lfhExtraLen = lfhBuf.getShort(28).toInt() and 0xFFFF
                        dataOffset = lfhOffset + 30L + lfhNameLen + lfhExtraLen

                        if ((lfhFlags and 0x0001) != 0 && !seenFakeEncrypt) {
                            seenFakeEncrypt = true
                            badPackReasons.add("BadPack evasion: fake ZIP encryption flag in Local File Header ($name)")
                        }
                        if (lfhMethod != 0 && lfhMethod != 8 && !isDir && !seenBadMethod) {
                            seenBadMethod = true
                            badPackReasons.add("BadPack evasion: unsupported compression method ($lfhMethod) in Local File Header ($name)")
                        }
                        val hasDataDesc = ((lfhFlags and 0x0008) != 0) || ((cdFlags and 0x0008) != 0)
                        if (lfhMethod != cdMethod && !isDir && !seenLfhMismatch) {
                            seenLfhMismatch = true
                            badPackReasons.add("BadPack evasion: Local vs Central Directory compression mismatch ($lfhMethod vs $cdMethod) on $name")
                        } else if (isCriticalEntry && !hasDataDesc && lfhComp != 0xFFFFFFFFL && lfhComp != compSize && !seenLfhMismatch) {
                            seenLfhMismatch = true
                            badPackReasons.add("BadPack evasion: Local vs Central Directory size mismatch on $name")
                        }
                    }
                }
            }

            entries.add(
                RawEntry(
                    name = name,
                    isDirectory = isDir,
                    cdMethod = cdMethod,
                    cdFlags = cdFlags,
                    compSize = compSize,
                    uncompSize = uncompSize,
                    lfhOffset = lfhOffset,
                    dataOffset = dataOffset
                )
            )
        }

        if (manifestFileCount > 1) {
            badPackReasons.add("BadPack evasion: duplicate AndroidManifest.xml entries ($manifestFileCount) in ZIP directory")
        }

        return ParsedArchive(true, false, cdOffset, entries, badPackReasons)
    }

    fun resolveDataOffset(channel: FileChannel, entry: RawEntry): Long {
        if (entry.dataOffset >= 0L) return entry.dataOffset
        if (entry.lfhOffset < 0L) return -1L
        val lfh = readAt(channel, entry.lfhOffset, 30)
        if (lfh.size < 30) return -1L
        val buf = ByteBuffer.wrap(lfh).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.getInt(0) != SIG_LFH) return -1L
        val nameLen = buf.getShort(26).toInt() and 0xFFFF
        val extraLen = buf.getShort(28).toInt() and 0xFFFF
        return entry.lfhOffset + 30L + nameLen + extraLen
    }

    /**
     * Tolerantly extracts up to [maxUncompBytes] from an entry, matching Android's runtime:
     * - Method 8 (DEFLATED): raw Inflater(true), falling back to raw STORED bytes if BadPack lied about DEFLATE.
     * - Method 0 (STORED) or tampered unknown method: reads raw bytes using uncompSize (just like Android's installer).
     */
    fun readEntryBytes(channel: FileChannel, entry: RawEntry, maxUncompBytes: Int): ByteArray {
        val dataOff = resolveDataOffset(channel, entry)
        if (dataOff < 0L) return ByteArray(0)
        val fileSize = try { channel.size() } catch (_: Exception) { return ByteArray(0) }
        if (dataOff >= fileSize) return ByteArray(0)

        if (entry.cdMethod == 8) {
            val compLen = minOf(
                if (entry.compSize > 0L) entry.compSize else (fileSize - dataOff),
                fileSize - dataOff,
                (maxUncompBytes.toLong() * 2L).coerceAtMost(24L * 1024L * 1024L)
            ).toInt()
            if (compLen <= 0) return ByteArray(0)
            val compBytes = readAt(channel, dataOff, compLen)
            val inflated = tryInflateRaw(compBytes, maxUncompBytes)
            if (inflated != null && inflated.isNotEmpty()) {
                return inflated
            }
            // BadPack fallback: entry claimed DEFLATE but stored raw bytes
            return compBytes.copyOf(minOf(compBytes.size, maxUncompBytes))
        }

        val targetLen = if (entry.uncompSize > 0L) entry.uncompSize else entry.compSize
        val safeLen = minOf(targetLen, fileSize - dataOff, maxUncompBytes.toLong()).toInt()
        if (safeLen <= 0) return ByteArray(0)
        return readAt(channel, dataOff, safeLen)
    }

    /**
     * Streams decompressed (or raw STORED) bytes of an entry into [consumer] with bounded RAM (~128 KB).
     */
    fun streamEntry(
        channel: FileChannel,
        entry: RawEntry,
        maxUncompBytes: Int,
        consumer: (InputStream) -> Unit
    ) {
        val dataOff = resolveDataOffset(channel, entry)
        if (dataOff < 0L) return
        val fileSize = try { channel.size() } catch (_: Exception) { return }
        if (dataOff >= fileSize) return

        if (entry.cdMethod == 8) {
            val compLen = minOf(
                if (entry.compSize > 0L) entry.compSize else (fileSize - dataOff),
                fileSize - dataOff
            )
            if (compLen <= 0L) return
            val inflater = Inflater(true)
            var succeeded = false
            try {
                val sliceIn = ChannelSliceInputStream(channel, dataOff, compLen)
                val infIn = BoundedInflaterStream(sliceIn, inflater, maxUncompBytes)
                consumer(infIn)
                succeeded = true
            } catch (_: Exception) {
                // Fall back to raw STORED stream below
            } finally {
                inflater.end()
            }
            if (succeeded) return
        }

        val rawLen = minOf(
            if (entry.uncompSize > 0L) entry.uncompSize else entry.compSize,
            fileSize - dataOff,
            maxUncompBytes.toLong()
        )
        if (rawLen <= 0L) return
        consumer(ChannelSliceInputStream(channel, dataOff, rawLen))
    }

    /**
     * Inspects APK signing certificates across v1 (META-INF/*.RSA/.DSA/.EC) AND v2/v3 APK Signing Block
     * so SCAN APK detects public AOSP TestKey & Android Debug certificates without installing the APK.
     */
    fun inspectSigningCertificates(
        channel: FileChannel,
        archive: ParsedArchive,
        aospTestKeySha256: String
    ): ApkCertCheck {
        var foundTestKey = false
        var foundDebug = false
        val md = try { MessageDigest.getInstance("SHA-256") } catch (_: Exception) { return ApkCertCheck(false, false) }
        val cf = try { CertificateFactory.getInstance("X.509") } catch (_: Exception) { return ApkCertCheck(false, false) }

        fun checkCert(cert: X509Certificate) {
            try {
                val sha = md.digest(cert.encoded).joinToString("") { "%02X".format(it) }
                if (sha == aospTestKeySha256) foundTestKey = true
                val subj = cert.subjectX500Principal?.name.orEmpty()
                if (subj.contains("CN=Android Debug", ignoreCase = true)) foundDebug = true
            } catch (_: Exception) {
                // Ignore malformed cert
            }
        }

        // 1. Check v1 PKCS#7 signature files (META-INF/*.RSA, *.DSA, *.EC)
        for (entry in archive.entries) {
            if (entry.isDirectory) continue
            val lower = entry.name.lowercase(Locale.US)
            if (lower.startsWith("meta-inf/") &&
                (lower.endsWith(".rsa") || lower.endsWith(".dsa") || lower.endsWith(".ec"))
            ) {
                val bytes = readEntryBytes(channel, entry, 512_000)
                if (bytes.isNotEmpty()) {
                    try {
                        val certs = cf.generateCertificates(ByteArrayInputStream(bytes))
                        for (c in certs) {
                            if (c is X509Certificate) checkCert(c)
                        }
                    } catch (_: Exception) {
                        // Ignore non-standard PKCS#7 block
                    }
                }
            }
        }

        // 2. Check v2 / v3 APK Signing Block immediately preceding Central Directory
        if (!foundTestKey && archive.cdOffset >= 32L) {
            try {
                val footer = readAt(channel, archive.cdOffset - 24L, 24)
                if (footer.size == 24) {
                    val magic = String(footer, 8, 16, Charsets.US_ASCII)
                    if (magic == APK_SIG_BLOCK_MAGIC) {
                        val blockSize = ByteBuffer.wrap(footer, 0, 8).order(ByteOrder.LITTLE_ENDIAN).long
                        if (blockSize in 32L..MAX_SIG_BLOCK_BYTES.toLong()) {
                            val blockStart = archive.cdOffset - blockSize - 8L
                            if (blockStart >= 0L) {
                                val pairsLen = (blockSize - 24L).toInt()
                                if (pairsLen > 12) {
                                    val blockData = readAt(channel, blockStart + 8L, pairsLen)
                                    extractV2V3Certs(blockData, cf, ::checkCert)
                                }
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // Safe fallback
            }
        }

        return ApkCertCheck(foundTestKey, foundDebug)
    }

    private fun extractV2V3Certs(
        pairsBytes: ByteArray,
        cf: CertificateFactory,
        onCert: (X509Certificate) -> Unit
    ) {
        val buf = ByteBuffer.wrap(pairsBytes).order(ByteOrder.LITTLE_ENDIAN)
        var pos = 0
        while (pos + 12 <= pairsBytes.size) {
            val pairLen = buf.getLong(pos)
            pos += 8
            if (pairLen < 4L || pos + pairLen > pairsBytes.size) break
            val id = buf.getInt(pos)
            val valStart = pos + 4
            val valLen = (pairLen - 4L).toInt()
            pos += pairLen.toInt()

            if (id == APK_V2_SCHEME_ID || id == APK_V3_SCHEME_ID) {
                try {
                    val schemeBuf = ByteBuffer.wrap(pairsBytes, valStart, valLen).order(ByteOrder.LITTLE_ENDIAN)
                    if (schemeBuf.remaining() < 4) continue
                    val signersLen = schemeBuf.int
                    val signersEnd = schemeBuf.position() + signersLen
                    if (signersLen <= 0 || signersEnd > valStart + valLen) continue
                    while (schemeBuf.position() + 4 <= signersEnd) {
                        val signerLen = schemeBuf.int
                        val signerEnd = schemeBuf.position() + signerLen
                        if (signerLen <= 0 || signerEnd > signersEnd) break
                        // signedData
                        if (schemeBuf.position() + 4 <= signerEnd) {
                            val signedDataLen = schemeBuf.int
                            val signedDataEnd = schemeBuf.position() + signedDataLen
                            if (signedDataLen > 0 && signedDataEnd <= signerEnd) {
                                // skip digests
                                if (schemeBuf.position() + 4 <= signedDataEnd) {
                                    val digestsLen = schemeBuf.int
                                    if (digestsLen >= 0 && schemeBuf.position() + digestsLen + 4 <= signedDataEnd) {
                                        (schemeBuf as Buffer).position(schemeBuf.position() + digestsLen)
                                        val certsLen = schemeBuf.int
                                        val certsEnd = schemeBuf.position() + certsLen
                                        if (certsLen > 0 && certsEnd <= signedDataEnd) {
                                            while (schemeBuf.position() + 4 <= certsEnd) {
                                                val certLen = schemeBuf.int
                                                if (certLen <= 0 || schemeBuf.position() + certLen > certsEnd) break
                                                val certDer = ByteArray(certLen)
                                                schemeBuf.get(certDer)
                                                try {
                                                    val cert = cf.generateCertificate(ByteArrayInputStream(certDer)) as? X509Certificate
                                                    if (cert != null) onCert(cert)
                                                } catch (_: Exception) {
                                                    // Ignore single cert parse failure
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        (schemeBuf as Buffer).position(signerEnd)
                    }
                } catch (_: Exception) {
                    // Safe fallback
                }
            }
        }
    }

    private data class EocdInfo(
        val eocdOffset: Long,
        val cdSize: Long,
        val cdOffset: Long
    )

    private fun findEocd(channel: FileChannel, fileSize: Long): EocdInfo? {
        val searchLen = minOf(fileSize, 65_557L).toInt()
        val start = fileSize - searchLen
        val tail = readAt(channel, start, searchLen)
        if (tail.size < 22) return null
        val buf = ByteBuffer.wrap(tail).order(ByteOrder.LITTLE_ENDIAN)
        for (i in (tail.size - 22) downTo 0) {
            if (buf.getInt(i) == SIG_EOCD) {
                val commentLen = buf.getShort(i + 20).toInt() and 0xFFFF
                if (i + 22 + commentLen == tail.size) {
                    val cdSize = buf.getInt(i + 12).toLong() and 0xFFFFFFFFL
                    val cdOffset = buf.getInt(i + 16).toLong() and 0xFFFFFFFFL
                    return EocdInfo(start + i, cdSize, cdOffset)
                }
            }
        }
        return null
    }

    private fun readAt(channel: FileChannel, offset: Long, length: Int): ByteArray {
        if (length <= 0 || offset < 0L) return ByteArray(0)
        val buf = ByteBuffer.allocate(length)
        var pos = offset
        while (buf.hasRemaining()) {
            val r = channel.read(buf, pos)
            if (r <= 0) break
            pos += r
        }
        val total = buf.position()
        return if (total == length) buf.array() else buf.array().copyOf(total)
    }

    private fun tryInflateRaw(compBytes: ByteArray, maxOut: Int): ByteArray? {
        val inflater = Inflater(true)
        return try {
            inflater.setInput(compBytes)
            val out = ByteArrayOutputStream(minOf(maxOut, compBytes.size * 2).coerceAtLeast(1024))
            val tmp = ByteArray(16_384)
            var total = 0
            while (!inflater.finished() && total < maxOut) {
                val count = inflater.inflate(tmp, 0, minOf(tmp.size, maxOut - total))
                if (count == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                } else {
                    out.write(tmp, 0, count)
                    total += count
                }
            }
            out.toByteArray()
        } catch (_: Exception) {
            null
        } finally {
            inflater.end()
        }
    }

    private class ChannelSliceInputStream(
        private val channel: FileChannel,
        startOffset: Long,
        length: Long
    ) : InputStream() {
        private var pos = startOffset
        private val end = startOffset + length
        private val singleBuf = ByteBuffer.allocate(1)

        override fun read(): Int {
            if (pos >= end) return -1
            (singleBuf as Buffer).clear()
            val r = channel.read(singleBuf, pos)
            if (r <= 0) return -1
            pos += r
            return singleBuf.get(0).toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (pos >= end) return -1
            val toRead = minOf(len.toLong(), end - pos).toInt()
            if (toRead <= 0) return 0
            val buf = ByteBuffer.wrap(b, off, toRead)
            val r = channel.read(buf, pos)
            if (r <= 0) return -1
            pos += r
            return r
        }
    }

    private class BoundedInflaterStream(
        private val rawIn: InputStream,
        private val inflater: Inflater,
        private val maxUncompBytes: Int
    ) : InputStream() {
        private val inBuf = ByteArray(32_768)
        private val single = ByteArray(1)
        private var totalOut = 0

        override fun read(): Int {
            val r = read(single, 0, 1)
            return if (r == -1) -1 else (single[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (totalOut >= maxUncompBytes || inflater.finished()) return -1
            val allowed = minOf(len, maxUncompBytes - totalOut)
            if (allowed <= 0) return -1
            while (true) {
                val n = inflater.inflate(b, off, allowed)
                if (n > 0) {
                    totalOut += n
                    return n
                }
                if (inflater.finished() || inflater.needsDictionary()) return -1
                if (inflater.needsInput()) {
                    val r = rawIn.read(inBuf)
                    if (r <= 0) return -1
                    inflater.setInput(inBuf, 0, r)
                }
            }
        }
    }
}
