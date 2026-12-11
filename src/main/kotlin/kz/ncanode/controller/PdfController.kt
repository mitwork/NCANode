package kz.ncanode.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import kz.ncanode.dto.request.PadesExtendRequest
import kz.ncanode.dto.request.PdfSignBatchRequest
import kz.ncanode.dto.request.PdfSignRequest
import kz.ncanode.dto.request.PdfVerifyBatchRequest
import kz.ncanode.dto.request.PdfVerifyRequest
import kz.ncanode.dto.response.PadesResponse
import kz.ncanode.dto.response.PdfSignBatchResponse
import kz.ncanode.dto.response.PdfSignResponse
import kz.ncanode.dto.response.PdfVerificationResponse
import kz.ncanode.dto.response.PdfVerifyBatchResponse
import kz.ncanode.service.PdfService
import kz.ncanode.service.UpstreamCompatService
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@Tag(name = "PDF", description = "Подпись и верификация PDF (PAdES/CAdES-T)")
@RestController
@RequestMapping("/pdf")
class PdfController(
    private val pdfService: PdfService,
    private val upstreamCompat: UpstreamCompatService,
) {

    /** С `padesLevel` (запрос NCANode 3.5) подпись делает `/pades/sign`. */
    @PostMapping("/sign")
    fun sign(@Valid @RequestBody request: PdfSignRequest): ResponseEntity<PdfSignResponse> =
        ResponseEntity.ok(
            if (request.padesLevel != null) upstreamCompat.pdfSign(request) else pdfService.sign(request),
        )

    /**
     * Повышение уровня PAdES в форме NCANode 3.5 (поле `padesLevel`). То же,
     * что `/pades/extend`, но документ, уже достигший уровня, возвращается без
     * изменений.
     */
    @Operation(summary = "Raise a PAdES document level (NCANode 3.5 request shape) — see /pades/extend")
    @PostMapping("/extend")
    fun extend(@Valid @RequestBody request: PadesExtendRequest): ResponseEntity<PadesResponse> =
        ResponseEntity.ok(upstreamCompat.pdfExtend(request))

    @PostMapping("/sign/batch")
    fun signBatch(@Valid @RequestBody request: PdfSignBatchRequest): ResponseEntity<PdfSignBatchResponse> =
        ResponseEntity.ok(pdfService.signBatch(request))

    @PostMapping("/verify")
    fun verify(@Valid @RequestBody request: PdfVerifyRequest): ResponseEntity<PdfVerificationResponse> =
        ResponseEntity.ok(pdfService.verify(request))

    @PostMapping("/verify/batch")
    fun verifyBatch(@Valid @RequestBody request: PdfVerifyBatchRequest): ResponseEntity<PdfVerifyBatchResponse> =
        ResponseEntity.ok(pdfService.verifyBatch(request))
}
