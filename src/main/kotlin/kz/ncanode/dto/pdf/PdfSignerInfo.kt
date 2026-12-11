package kz.ncanode.dto.pdf

import com.fasterxml.jackson.annotation.JsonIgnore
import kz.ncanode.dto.certificate.CertificateInfo
import java.util.Date

data class PdfSignerInfo(
    val isValid: Boolean = false,
    val reason: String? = null,
    val location: String? = null,
    val contactInfo: String? = null,
    val signDate: Date? = null,
    val certificate: CertificateInfo? = null,
    val signatureAlgorithm: String? = null,
    val digestAlgorithm: String? = null,
    /**
     * Покрывает ли `/ByteRange` этой подписи весь документ от 0 до EOF
     * (PAdES / ISO 32000-1 §12.8.1). `false` означает, что после подписанной
     * ревизии в файл дописан incremental update — подпись криптографически
     * валидна, но не защищает текущее содержимое документа.
     */
    val coversWholeDocument: Boolean = false,
    /**
     * Это документная метка времени (`/DocTimeStamp`), а не подпись.
     *
     * В словарях подписей PDF они лежат вперемешку с подписями, но подписантом
     * метка не является: её содержимое — токен RFC 3161 над байтами
     * `/ByteRange`, а не CMS с подписанными атрибутами. Проверяется она
     * соответственно тоже иначе.
     */
    val documentTimestamp: Boolean = false,
    /**
     * Сошлось ли значение подписи — без учёта метки и доверия к сертификату.
     * Служебное, для слоя AdES: `isValid` сводит всё в один флаг, а различать
     * «подпись испорчена», «метка не прошла» и «сертификат не доверен» ему
     * нужно. В JSON не выводится. `null` — проверить было нечем.
     */
    @get:JsonIgnore
    val signatureIntact: Boolean? = null,
    /**
     * Метка времени подписи: `null` — не заявлена (или до неё не дошло),
     * `false` — заявлена, но не прошла. Служебное, в JSON не выводится.
     */
    @get:JsonIgnore
    val timestampVerified: Boolean? = null,
)
