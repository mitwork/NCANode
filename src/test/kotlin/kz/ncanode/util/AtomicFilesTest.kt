package kz.ncanode.util

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldEndWith
import java.io.File
import java.nio.file.Files

class AtomicFilesTest : FunSpec({

    fun tempFiles(directory: File) = directory.listFiles().orEmpty().filter { it.name.endsWith(TEMP_FILE_SUFFIX) }

    test("two writers of the same file never share a temporary file") {
        // При фиксированном `<имя>.tmp` две одновременные загрузки одного CRL
        // писали в один временный файл вперемешку.
        val directory = Files.createTempDirectory("atomic-files").toFile()
        val target = File(directory, "list.crl").toPath()

        writeAtomically(target) { outer ->
            writeAtomically(target) { inner ->
                inner shouldNotBe outer
                Files.write(inner, "inner".toByteArray())
            }
            Files.write(outer, "outer".toByteArray())
        }

        // Каждый перенос ставит на место файл целиком; побеждает последний.
        target.toFile().readText() shouldBe "outer"
        tempFiles(directory).shouldBeEmpty()
    }

    test("a failed write keeps the previous file and leaves no temporary file") {
        val directory = Files.createTempDirectory("atomic-files").toFile()
        val target = File(directory, "root.cer").apply { writeText("previous") }

        shouldThrow<IllegalStateException> {
            writeAtomically(target.toPath()) { temp ->
                Files.write(temp, "partial".toByteArray())
                error("disk full")
            }
        }

        target.readText() shouldBe "previous"
        tempFiles(directory).shouldBeEmpty()
    }

    test("temporary files do not look like cache entries") {
        // Фильтры кэша смотрят на расширение (.crl, .idx, .cer): временный
        // файл не должен под них попадать.
        val directory = Files.createTempDirectory("atomic-files").toFile()
        val target = File(directory, "list.crl").toPath()

        writeAtomically(target) { temp ->
            temp.fileName.toString() shouldEndWith TEMP_FILE_SUFFIX
            Files.write(temp, byteArrayOf(1))
        }
    }

    test("only stale temporary files are cleaned up") {
        val directory = Files.createTempDirectory("atomic-files").toFile()
        val now = System.currentTimeMillis()
        val stale = File(directory, "a.crl.1.tmp").apply { writeText("x"); setLastModified(now - 10_000) }
        val fresh = File(directory, "b.crl.2.tmp").apply { writeText("x"); setLastModified(now - 1_000) }
        val entry = File(directory, "c.crl").apply { writeText("x"); setLastModified(now - 10_000) }

        deleteStaleTempFiles(directory, maxAgeMillis = 5_000, now = now)

        stale.exists() shouldBe false
        fresh.isFile shouldBe true
        entry.isFile shouldBe true
    }
})
