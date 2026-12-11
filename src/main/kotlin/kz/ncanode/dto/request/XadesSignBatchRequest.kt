package kz.ncanode.dto.request

import jakarta.validation.Valid
import jakarta.validation.constraints.NotEmpty
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.ades.SignaturePackaging
import kz.ncanode.dto.tsp.TsaPolicy

/**
 * Batch-вариант [XadesSignRequest]: подписывает массив XML одним и тем же
 * набором signer'ов до одного уровня.
 */
class XadesSignBatchRequest {
    @NotEmpty
    var xmls: List<String> = emptyList()

    @NotEmpty
    var signers: List<@Valid SignerRequest> = emptyList()

    /** Требуемый уровень подписи. По умолчанию базовый. */
    var level: AdesLevel = AdesLevel.B

    /**
     * Размещение подписи: `ENVELOPED` — подпись внутри документа,
     * `ENVELOPING` — документ внутри подписи (один подписант).
     */
    var packaging: SignaturePackaging = SignaturePackaging.ENVELOPED

    /** Политика TSA; применяется начиная с уровня T. */
    var tsaPolicy: TsaPolicy? = null

    /**
     * Подпись не мешает подписям, добавленным после неё: ссылка исключает из
     * покрытия все `ds:Signature`, а не только свою (параметр с тем же именем
     * есть у NCALayer, форма трансформа совпадает). Нужен, если документ будут
     * доподписывать и проверять валидатором НУЦ.
     *
     * Не задан — режим наследуется от подписей, уже лежащих в документе (если
     * все они `multiSignable`), иначе берётся из `NCANODE_XADES_MULTI_SIGNABLE`.
     * Только для `ENVELOPED`.
     */
    var multiSignable: Boolean? = null
}
