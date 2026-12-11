@file:JvmName("AtomicFiles")

package kz.ncanode.util

import org.slf4j.LoggerFactory
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption

private val log = LoggerFactory.getLogger("kz.ncanode.util.AtomicFiles")

/** Суффикс временных файлов атомарной записи. */
const val TEMP_FILE_SUFFIX = ".tmp"

/**
 * Записывает [target] атомарно: [write] пишет во временный файл рядом с ним,
 * затем временный переносится поверх. Читатель видит либо прежний файл, либо
 * новый целиком; если [write] бросил исключение, прежний файл остаётся на
 * месте, а временный удаляется.
 *
 * Имя временного файла уникально (`Files.createTempFile`), а не `<имя>.tmp`:
 * при фиксированном имени два потока, пишущие один и тот же файл (две
 * одновременные проверки с одним и тем же CRL DP), писали бы в один временный
 * файл вперемешку и переносили бы на место испорченный результат. Оканчивается
 * имя на [TEMP_FILE_SUFFIX], поэтому под фильтры по расширению кэша (`.crl`,
 * `.idx`, `.crt`) не попадает.
 */
fun <T> writeAtomically(target: Path, write: (Path) -> T): T {
    val directory = target.toAbsolutePath().parent
    val temp = Files.createTempFile(directory, "${target.fileName}.", TEMP_FILE_SUFFIX)
    try {
        val result = write(temp)
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING)
        }
        return result
    } finally {
        // После переноса временного файла уже нет, и вызов ничего не делает.
        try {
            Files.deleteIfExists(temp)
        } catch (e: IOException) {
            log.debug("Could not remove temporary file {}: {}", temp, e.message)
        }
    }
}

/**
 * Удаляет из [directory] временные файлы атомарной записи старше [maxAgeMillis].
 *
 * Обычно временный файл убирает сам [writeAtomically]; остаются они только
 * после аварийного завершения процесса. С уникальными именами такие хвосты
 * больше не перезаписываются следующей загрузкой, поэтому их нужно подбирать.
 * Порог по возрасту — чтобы не тронуть файл, который прямо сейчас пишет другой
 * поток.
 */
fun deleteStaleTempFiles(directory: File, maxAgeMillis: Long, now: Long = System.currentTimeMillis()) {
    val files = directory.listFiles() ?: return
    for (file in files) {
        if (!file.isFile || !file.name.endsWith(TEMP_FILE_SUFFIX)) continue
        if (now - file.lastModified() <= maxAgeMillis) continue
        if (file.delete()) {
            log.info("Deleted stale temporary file {}", file)
        } else {
            log.warn("Could not delete stale temporary file {}", file)
        }
    }
}
