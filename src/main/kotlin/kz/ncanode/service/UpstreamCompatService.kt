package kz.ncanode.service

import kz.ncanode.dto.ades.SignaturePackaging
import kz.ncanode.dto.request.CadesExtendRequest
import kz.ncanode.dto.request.CadesSignRequest
import kz.ncanode.dto.request.CmsCreateRequest
import kz.ncanode.dto.request.PadesExtendRequest
import kz.ncanode.dto.request.PadesSignRequest
import kz.ncanode.dto.request.PdfSignRequest
import kz.ncanode.dto.request.XadesSignRequest
import kz.ncanode.dto.request.XmlSignRequest
import kz.ncanode.dto.response.CadesResponse
import kz.ncanode.dto.response.CmsResponse
import kz.ncanode.dto.response.PadesResponse
import kz.ncanode.dto.response.PdfSignResponse
import kz.ncanode.dto.response.XmlSignResponse
import kz.ncanode.exception.ClientException
import org.springframework.stereotype.Service

/**
 * Запросы NCANode 3.5 (апстрим, `ncanode-kz/NCANode`) к AdES.
 *
 * Апстрим добавил уровни AdES не отдельными эндпойнтами, как мы, а полями в
 * старых: `cadesLevel` в `/cms/sign`, `xadesLevel` в `/xml/sign`,
 * `padesLevel` в `/pdf/sign`, плюс `POST /cms/extend` и `POST /pdf/extend`.
 * Без этого слоя у нас такие поля молча игнорировались: Jackson пропускает
 * неизвестные свойства, и клиент, попросивший LT, получал простую подпись с
 * ответом 200.
 *
 * Здесь запрос апстрима переводится в запрос наших `/cades`, `/xades` и
 * `/pades` — подпись та же, что выпускают они. Ответ — в форме старого
 * эндпойнта (`cms` / `xml` / `pdf`), как ждёт клиент апстрима. AdES-поля в
 * ответах старых `verify` не повторяются: для этого есть `/cades/verify`,
 * `/xades/verify` и `/pades/verify`.
 *
 * Слой отдельный, а не внутри `CmsService` / `XmlService` / `PdfService`,
 * потому что AdES-сервисы сами на них опираются.
 */
@Service
class UpstreamCompatService(
    private val cadesService: CadesService,
    private val xadesService: XadesService,
    private val padesService: PadesService,
    private val xmlService: XmlService,
) {

    /** `POST /cms/sign` с `cadesLevel`. */
    fun cmsSign(request: CmsCreateRequest): CmsResponse =
        CmsResponse(cms = cadesService.sign(cadesRequestOf(request)).cms)

    /**
     * `PATCH /cms/sign` и `POST /cms/sign/add` с `cadesLevel`. Апстрим здесь
     * отвечает 400 («Co-signing with a CAdES profile is not supported»), а у
     * нас доподписание на уровне есть — `PATCH /cades/sign`, — поэтому
     * выполняем его, а не отказываем.
     */
    fun cmsAddSigners(request: CmsCreateRequest): CmsResponse =
        CmsResponse(cms = cadesService.coSign(cadesRequestOf(request)).cms)

    /**
     * `POST /cms/extend`. В отличие от `/cades/extend`, подпись, уже достигшая
     * уровня, возвращается без изменений — так ведёт себя апстрим.
     */
    fun cmsExtend(request: CadesExtendRequest): CadesResponse =
        cadesService.extend(request, keepIfReached = true)

    /**
     * `POST /xml/sign` с `xadesLevel`.
     *
     * `clearSignatures` и `trimXml` применяются до подписи, как в обычном
     * `/xml/sign`. `referenceUri` с XAdES не поддерживается: наш XAdES
     * подписывает документ целиком, а подпись части документа наша же
     * проверка отвергла бы.
     */
    fun xmlSign(request: XmlSignRequest): XmlSignResponse {
        if (request.signers.any { !it.referenceUri.isNullOrEmpty() }) {
            throw ClientException("referenceUri is not supported together with xadesLevel")
        }

        val xml = if (request.isClearSignatures || request.isTrimXml) {
            val document = xmlService.read(request.xml, request.isClearSignatures)
            if (request.isTrimXml) xmlService.removeWhitespace(document.document)
            document.toString()
        } else {
            request.xml
        }

        val signed = xadesService.sign(
            XadesSignRequest().apply {
                this.xml = xml
                signers = request.signers
                level = requireNotNull(request.xadesLevel)
                packaging = SignaturePackaging.ENVELOPED
                tsaPolicy = request.tsaPolicy
            },
        )
        return XmlSignResponse(xml = signed.xml)
    }

    /** `POST /pdf/sign` с `padesLevel`. */
    fun pdfSign(request: PdfSignRequest): PdfSignResponse {
        val signed = padesService.sign(
            PadesSignRequest().apply {
                pdf = request.pdf
                signers = request.signers.map { legacy ->
                    PadesSignRequest.PadesSigner().apply {
                        signer = legacy.signer
                        reason = legacy.reason
                        location = legacy.location
                        contactInfo = legacy.contactInfo
                    }
                }
                level = requireNotNull(request.padesLevel)
                tsaPolicy = request.tsaPolicy
            },
        )
        return PdfSignResponse(pdf = signed.pdf)
    }

    /**
     * `POST /pdf/extend`. Как и у апстрима, доступны LT и LTA, а документ,
     * уже достигший уровня, возвращается без изменений.
     */
    fun pdfExtend(request: PadesExtendRequest): PadesResponse =
        padesService.extend(request, keepIfReached = true)

    private fun cadesRequestOf(request: CmsCreateRequest) = CadesSignRequest().apply {
        data = request.data
        cms = request.cms
        signers = request.signers
        level = requireNotNull(request.cadesLevel)
        isDetached = request.isDetached
        tsaPolicy = request.tsaPolicy
    }
}
