package kz.ncanode.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import kz.ncanode.dto.request.CadesExtendRequest
import kz.ncanode.dto.request.CmsCreateBatchRequest
import kz.ncanode.dto.request.CmsCreateRequest
import kz.ncanode.dto.request.CmsExtractBatchRequest
import kz.ncanode.dto.request.CmsVerifyBatchRequest
import kz.ncanode.dto.request.CmsVerifyRequest
import kz.ncanode.dto.response.CadesResponse
import kz.ncanode.dto.response.CmsBatchResponse
import kz.ncanode.dto.response.CmsDataResponse
import kz.ncanode.dto.response.CmsExtractBatchResponse
import kz.ncanode.dto.response.CmsResponse
import kz.ncanode.dto.response.CmsVerificationBatchResponse
import kz.ncanode.dto.response.CmsVerificationResponse
import kz.ncanode.service.CmsService
import kz.ncanode.service.UpstreamCompatService
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PatchMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@Tag(name = "CMS", description = "PKCS#7/CMS подписи (attached/detached), addSigners, CAdES-T")
@RestController
@RequestMapping("/cms")
class CmsController(
    private val cmsService: CmsService,
    private val upstreamCompat: UpstreamCompatService,
) {

    /** С `cadesLevel` (запрос NCANode 3.5) подпись делает `/cades/sign`. */
    @PostMapping("/sign")
    fun sign(@Valid @RequestBody request: CmsCreateRequest): ResponseEntity<CmsResponse> =
        ResponseEntity.ok(
            if (request.cadesLevel != null) upstreamCompat.cmsSign(request) else cmsService.create(request),
        )

    /**
     * Добавляет нового signer'а к существующему CMS (re-sign).
     *
     * PATCH семантически точен: это partial-update существующего CMS-ресурса
     * (RFC 5789), а не создание нового. URL тот же что у POST /cms/sign —
     * один ресурс, два глагола.
     */
    @PatchMapping("/sign")
    fun signPatch(@Valid @RequestBody request: CmsCreateRequest): ResponseEntity<CmsResponse> =
        ResponseEntity.ok(addSigners(request))

    /**
     * Алиас `PATCH /cms/sign` — путь NCANode 3.x (апстрим). Раньше был помечен
     * к удалению в v5, но в апстриме 3.5 это основной путь доподписания, и
     * удалять его значит ломать его клиентов.
     */
    @Operation(summary = "Alias for PATCH /cms/sign (NCANode 3.x path)")
    @PostMapping("/sign/add")
    fun signAdd(@Valid @RequestBody request: CmsCreateRequest): ResponseEntity<CmsResponse> =
        ResponseEntity.ok(addSigners(request))

    /** С `cadesLevel` доподписание делает `PATCH /cades/sign`. */
    private fun addSigners(request: CmsCreateRequest): CmsResponse =
        if (request.cadesLevel != null) upstreamCompat.cmsAddSigners(request) else cmsService.addSigners(request)

    /**
     * Повышение уровня CAdES в форме NCANode 3.5 (поле `cadesLevel`). То же,
     * что `/cades/extend`, но подпись, уже достигшая уровня, возвращается без
     * изменений, а не отвергается.
     */
    @Operation(summary = "Raise a CAdES signature level (NCANode 3.5 request shape) — see /cades/extend")
    @PostMapping("/extend")
    fun extend(@Valid @RequestBody request: CadesExtendRequest): ResponseEntity<CadesResponse> =
        ResponseEntity.ok(upstreamCompat.cmsExtend(request))

    @PostMapping("/sign/batch")
    fun signBatch(@Valid @RequestBody request: CmsCreateBatchRequest): ResponseEntity<CmsBatchResponse> =
        ResponseEntity.ok(cmsService.createBatch(request))

    @PostMapping("/verify")
    fun verify(@Valid @RequestBody request: CmsVerifyRequest): ResponseEntity<CmsVerificationResponse> =
        ResponseEntity.ok(
            cmsService.verify(
                request.cms,
                request.data,
                request.checkOcsp,
                request.checkCrl,
            )
        )

    @PostMapping("/verify/batch")
    fun verifyBatch(@Valid @RequestBody request: CmsVerifyBatchRequest): ResponseEntity<CmsVerificationBatchResponse> =
        ResponseEntity.ok(cmsService.verifyBatch(request))

    @PostMapping("/extract")
    fun extract(@Valid @RequestBody request: CmsVerifyRequest): ResponseEntity<CmsDataResponse> =
        ResponseEntity.ok(cmsService.extract(request.cms))

    @PostMapping("/extract/batch")
    fun extractBatch(@Valid @RequestBody request: CmsExtractBatchRequest): ResponseEntity<CmsExtractBatchResponse> =
        ResponseEntity.ok(cmsService.extractBatch(request))
}
