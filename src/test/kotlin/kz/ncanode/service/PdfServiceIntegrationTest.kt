package kz.ncanode.service

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kz.ncanode.TestResources
import kz.ncanode.dto.certificate.CertificateRevocation
import kz.ncanode.dto.request.PdfSignBatchRequest
import kz.ncanode.dto.request.PdfSignRequest
import kz.ncanode.dto.request.PdfVerifyBatchRequest
import kz.ncanode.dto.request.PdfVerifyRequest
import kz.ncanode.dto.request.SignerRequest
import kz.ncanode.exception.ClientException
import kz.ncanode.exception.NoSignaturesFoundException
import org.apache.pdfbox.pdmodel.PDDocument
import org.apache.pdfbox.pdmodel.PDPage
import org.apache.pdfbox.pdmodel.PDPageContentStream
import org.apache.pdfbox.pdmodel.font.Standard14Fonts
import org.apache.pdfbox.pdmodel.font.PDType1Font
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles
import java.io.ByteArrayOutputStream
import java.util.Base64

@SpringBootTest
@ActiveProfiles("test")
class PdfServiceIntegrationTest(
    @param:Autowired private val pdfService: PdfService,
    @param:Autowired private val caService: CaService,
) : FunSpec({


    beforeSpec { caService.updateCache(true) }

    fun signerOf(p12: String): PdfSignRequest.PdfSigner = PdfSignRequest.PdfSigner().apply {
        reason = "ncanode-test"
        location = "Almaty"
        signer = SignerRequest().apply {
            key = TestResources.loadAsBase64("p12/$p12")
            password = TestResources.P12_PASSWORD
        }
    }

    // Минимальный 1-страничный PDF, base64-encoded.
    val unsignedPdfBase64: String by lazy {
        PDDocument().use { doc ->
            val page = PDPage()
            doc.addPage(page)
            PDPageContentStream(doc, page).use { content ->
                content.beginText()
                content.setFont(PDType1Font(Standard14Fonts.FontName.HELVETICA), 12f)
                content.newLineAtOffset(100f, 700f)
                content.showText("NCANode test document")
                content.endText()
            }
            val baos = ByteArrayOutputStream()
            doc.save(baos)
            Base64.getEncoder().encodeToString(baos.toByteArray())
        }
    }

    test("sign + verify PDF roundtrip without TSP") {
        val signRequest = PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12"))
        }
        val signed = pdfService.sign(signRequest)
        signed.pdf.shouldNotBeNull()

        val verifyRequest = PdfVerifyRequest().apply {
            pdf = signed.pdf!!
        }
        val verification = pdfService.verify(verifyRequest)
        verification.valid shouldBe true
        verification.signers shouldHaveSize 1
        verification.signers[0].isValid shouldBe true
    }

    test("sign + verify PDF with TSP (CAdES-T) — genTime present in signer info") {
        val signRequest = PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12"))
            isWithTsp = true
        }
        val signed = pdfService.sign(signRequest)

        val verification = pdfService.verify(PdfVerifyRequest().apply {
            pdf = signed.pdf!!
        })
        verification.valid shouldBe true
        verification.signers shouldHaveSize 1
        val signer = verification.signers[0]
        signer.isValid shouldBe true
        signer.signDate.shouldNotBeNull()
        // CAdES-T: digestAlgorithm попадает в response (CMS digest OID).
        signer.digestAlgorithm.shouldNotBeNull()
    }

    test("sign with revoked p12 + verify with OCSP → invalid") {
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_revoked.p12"))
        })

        val verification = pdfService.verify(PdfVerifyRequest().apply {
            pdf = signed.pdf!!
            revocationCheck = setOf(CertificateRevocation.OCSP)
        })
        verification.valid shouldBe false
    }

    test("a document that is not a PDF is a client error, not a server failure") {
        // Раньше IOException разбора уходил в общий catch и становился 500.
        val notPdf = Base64.getEncoder().encodeToString("definitely not a pdf".toByteArray())
        shouldThrow<ClientException> { pdfService.verify(PdfVerifyRequest().apply { pdf = notPdf }) }
        shouldThrow<ClientException> {
            pdfService.sign(PdfSignRequest().apply { pdf = notPdf; signers = listOf(signerOf("individual_valid.p12")) })
        }
        shouldThrow<ClientException> { pdfService.verify(PdfVerifyRequest().apply { pdf = "###not-base64###" }) }
    }

    test("verify on unsigned PDF throws NoSignaturesFoundException") {
        val ex = try {
            pdfService.verify(PdfVerifyRequest().apply { pdf = unsignedPdfBase64 })
            null
        } catch (e: NoSignaturesFoundException) {
            e
        }
        ex.shouldNotBeNull()
    }

    test("signBatch + verifyBatch roundtrip on N PDFs with shared signer") {
        val request = PdfSignBatchRequest().apply {
            pdfs = listOf(unsignedPdfBase64, unsignedPdfBase64)
            signers = listOf(signerOf("individual_valid.p12"))
        }
        val signed = pdfService.signBatch(request)

        signed.results shouldHaveSize 2
        signed.results.forEach {
            it.status shouldBe 200
            it.pdf.shouldNotBeNull()
        }

        val verified = pdfService.verifyBatch(PdfVerifyBatchRequest().apply {
            pdfs = signed.results.map { it.pdf!! }
        })
        verified.results shouldHaveSize 2
        verified.results.forEach { it.valid shouldBe true }
    }

    test("signBatch: partial response — bad base64 doesn't kill others") {
        val request = PdfSignBatchRequest().apply {
            pdfs = listOf(unsignedPdfBase64, "###not-base64###", unsignedPdfBase64)
            signers = listOf(signerOf("individual_valid.p12"))
        }
        val response = pdfService.signBatch(request)

        response.results shouldHaveSize 3
        response.results[0].status shouldBe 200
        // Не-base64 — ошибка во входных данных (раньше 500).
        response.results[1].status shouldBe 400
        response.results[2].status shouldBe 200
    }

    test("verifyBatch: unsigned PDF item gets 404 NoSignaturesFoundException, signed item passes") {
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12"))
        })

        val response = pdfService.verifyBatch(PdfVerifyBatchRequest().apply {
            pdfs = listOf(signed.pdf!!, unsignedPdfBase64)
        })

        response.results shouldHaveSize 2
        response.results[0].valid shouldBe true
        // unsigned → NoSignaturesFoundException(status=404).
        response.results[1].valid shouldBe false
        response.results[1].status shouldBe 404
    }

    // --- Audit fix 2.2: PAdES coverage (ISO 32000-1 §12.8.1) ---
    test("verify: bytes appended after the signed revision → not whole-document, invalid") {
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12"))
        })
        val signedBytes = Base64.getDecoder().decode(signed.pdf!!)

        // Подделка: дописываем данные ПОСЛЕ подписанной ревизии. /ByteRange
        // существующей подписи их не покрывает — incremental-update forgery.
        val tamperedBytes = signedBytes + "\n% appended after signing\n".toByteArray()
        val tamperedB64 = Base64.getEncoder().encodeToString(tamperedBytes)

        val verification = pdfService.verify(PdfVerifyRequest().apply { pdf = tamperedB64 })
        verification.signers shouldHaveSize 1
        // Подпись криптографически валидна над исходными байтами...
        verification.signers[0].isValid shouldBe true
        // ...но больше не покрывает весь документ → весь результат невалиден.
        verification.signers[0].coversWholeDocument shouldBe false
        verification.valid shouldBe false
    }

    test("verify: freshly signed PDF covers the whole document") {
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12"))
        })
        val verification = pdfService.verify(PdfVerifyRequest().apply { pdf = signed.pdf!! })
        verification.valid shouldBe true
        verification.signers[0].coversWholeDocument shouldBe true
    }

    test("several signers in one request: each gets its own revision, all valid") {
        // PDFBox допускает одну подпись на сохранение: раньше второй signer
        // ронял запрос в 500 «Only one signature may be added in a document».
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(
                signerOf("individual_valid.p12").apply { reason = "first" },
                signerOf("legal_ceo_valid.p12").apply { reason = "second" },
            )
        }).pdf.shouldNotBeNull()

        val verification = pdfService.verify(PdfVerifyRequest().apply { pdf = signed })
        verification.valid shouldBe true
        verification.signers shouldHaveSize 2
        verification.signers.map { it.reason } shouldBe listOf("first", "second")
        verification.signers.forEach { it.isValid shouldBe true }
        // Каждая следующая ревизия подписывает предыдущие: файл целиком
        // покрывает только последняя подпись.
        verification.signers.map { it.coversWholeDocument } shouldBe listOf(false, true)
    }

    test("PdfSignerInfo fields populated: reason/location/contactInfo from request") {
        val signed = pdfService.sign(PdfSignRequest().apply {
            pdf = unsignedPdfBase64
            signers = listOf(signerOf("individual_valid.p12").apply {
                reason = "test-reason"
                location = "test-location"
                contactInfo = "test-contact"
            })
        })

        val verification = pdfService.verify(PdfVerifyRequest().apply {
            pdf = signed.pdf!!
        })
        verification.signers shouldHaveSize 1
        val signer = verification.signers[0]
        signer.reason shouldBe "test-reason"
        signer.location shouldBe "test-location"
        signer.contactInfo shouldBe "test-contact"
    }
})
