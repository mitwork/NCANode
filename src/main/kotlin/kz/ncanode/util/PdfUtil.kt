@file:JvmName("PdfUtil")

package kz.ncanode.util

import kz.ncanode.exception.ClientException
import org.apache.pdfbox.Loader
import org.apache.pdfbox.pdmodel.PDDocument
import org.apache.pdfbox.pdmodel.encryption.InvalidPasswordException
import java.io.IOException
import java.util.Base64

/**
 * Разбирает PDF из запроса.
 *
 * Документ, который PDFBox не может разобрать, пришёл от клиента — это 400.
 * Раньше `IOException` из разбора уходил в общий `catch (Exception)` сервисов
 * и становился 500 «Error verifying PDF», неотличимым от нашего сбоя.
 * Документ, зашифрованный паролем на открытие, — тот же случай: пароля в API
 * нет, и прочитать такой документ мы не можем.
 */
fun loadPdf(bytes: ByteArray): PDDocument = try {
    Loader.loadPDF(bytes)
} catch (e: InvalidPasswordException) {
    throw ClientException("PDF is encrypted with an open password and cannot be read", e)
} catch (e: IOException) {
    throw ClientException("Cannot parse PDF: ${e.message}", e)
}

/** Декодирует PDF из base64 запроса; не-base64 — ошибка клиента (400). */
fun decodePdfBase64(pdf: String): ByteArray = try {
    Base64.getDecoder().decode(pdf)
} catch (e: IllegalArgumentException) {
    throw ClientException("PDF is not valid base64", e)
}
