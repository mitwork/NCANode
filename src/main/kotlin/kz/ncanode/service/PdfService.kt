package kz.ncanode.service

import kz.gov.pki.kalkan.jce.provider.KalkanProvider
import kz.gov.pki.kalkan.jce.provider.cms.CMSException
import kz.gov.pki.kalkan.jce.provider.cms.CMSProcessableByteArray
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedData
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedDataGenerator
import kz.gov.pki.kalkan.jce.provider.cms.SignerInformation
import kz.gov.pki.kalkan.jce.provider.cms.SignerInformationStore
import kz.gov.pki.kalkan.tsp.TimeStampTokenInfo
import kz.ncanode.ades.PdfIncrementalUpdate
import kz.ncanode.dto.pdf.PdfSignerInfo
import kz.ncanode.dto.request.PdfSignBatchRequest
import kz.ncanode.dto.request.PdfSignRequest
import kz.ncanode.dto.request.PdfVerifyBatchRequest
import kz.ncanode.dto.request.PdfVerifyRequest
import kz.ncanode.dto.response.PdfSignBatchResponse
import kz.ncanode.dto.response.PdfSignResponse
import kz.ncanode.dto.response.PdfVerificationResponse
import kz.ncanode.dto.response.PdfVerifyBatchResponse
import kz.ncanode.dto.tsp.TsaPolicy
import kz.ncanode.exception.ApplicationException
import kz.ncanode.exception.ClientException
import kz.ncanode.exception.NoSignaturesFoundException
import kz.ncanode.exception.ServerException
import kz.ncanode.util.decodePdfBase64
import kz.ncanode.util.getDigestAlgorithmOidBYSignAlgorithmOid
import kz.ncanode.util.loadPdf
import kz.ncanode.util.mapPartial
import kz.ncanode.util.warnIfRevocationDisabled
import kz.ncanode.wrapper.CertificateWrapper
import kz.ncanode.wrapper.KalkanWrapper
import kz.ncanode.wrapper.KeyStoreWrapper
import org.apache.pdfbox.cos.COSName
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.SignatureInterface
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.security.cert.CertStore
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Calendar
import java.util.Date

@Service
class PdfService(
    private val kalkanWrapper: KalkanWrapper,
    private val tspService: TspService,
    private val certificateService: CertificateService,
) {

    /**
     * Signs a PDF document with digital signature.
     */
    fun sign(pdfSignRequest: PdfSignRequest): PdfSignResponse = try {
        // Ключи читаем все заранее: плохой пароль у второго подписанта должен
        // дать 400 до того, как первый успеет сходить за меткой времени.
        val keyStores = pdfSignRequest.signers.map { pdfSigner ->
            // Валидация (@NotNull @Valid) отсекает null раньше, но тип
            // nullable — оставляем защитный null-check как 400, не как NPE.
            val signerRequest = pdfSigner.signer
                ?: throw ClientException("signer must be specified")
            kalkanWrapper.read(listOf(signerRequest))[0].also {
                // п. 4 Правил №500/НҚ, если проверка включена конфигурацией.
                certificateService.ensureSignerCertificateUsable(it.certificate)
            }
        }

        // PDFBox ставит одну подпись на сохранение («Only one signature may be
        // added in a document»), поэтому у каждого подписанта своя инкрементная
        // ревизия поверх предыдущей — как в PadesService и как доподписывают
        // другие клиенты. Каждая следующая подпись покрывает предыдущие.
        var pdfBytes = decodePdfBase64(pdfSignRequest.pdf)
        pdfSignRequest.signers.zip(keyStores).forEach { (pdfSigner, keyStoreWrapper) ->
            pdfBytes = signRevision(pdfBytes, pdfSigner, keyStoreWrapper, pdfSignRequest)
        }
        PdfSignResponse(pdf = Base64.getEncoder().encodeToString(pdfBytes))
    } catch (e: ApplicationException) {
        // Намеренный 400 (пустой ключ/пароль из KalkanWrapper, отсутствующий
        // signer) не заворачиваем в 500.
        throw e
    } catch (e: Exception) {
        log.error("Error signing PDF", e)
        throw ServerException("Error signing PDF: ${e.message}", e)
    }

    /** Одна подпись — одна инкрементная ревизия поверх [pdf]. */
    private fun signRevision(
        pdf: ByteArray,
        pdfSigner: PdfSignRequest.PdfSigner,
        keyStoreWrapper: KeyStoreWrapper,
        request: PdfSignRequest,
    ): ByteArray = loadPdf(pdf).use { document ->
        val signature = PDSignature().apply {
            setFilter(PDSignature.FILTER_ADOBE_PPKLITE)
            setSubFilter(PDSignature.SUBFILTER_ETSI_CADES_DETACHED) // ETSI CADES
            setName(keyStoreWrapper.certificate.x509Certificate.subjectX500Principal.name)
            setLocation(pdfSigner.location)
            setReason(pdfSigner.reason)
            setContactInfo(pdfSigner.contactInfo)
            setSignDate(Calendar.getInstance())
        }

        document.addSignature(
            signature,
            PdfSignatureInterface(keyStoreWrapper, request.isWithTsp, request.tsaPolicy),
        )

        val outputStream = ByteArrayOutputStream()
        document.saveIncremental(outputStream)
        outputStream.toByteArray()
    }

    /**
     * Batch-подпись PDF: каждый PDF в [PdfSignBatchRequest.pdfs] подписывается
     * общим набором signer'ов и одинаковыми TSP/политикой. Partial-response.
     */
    fun signBatch(request: PdfSignBatchRequest): PdfSignBatchResponse {
        val items = request.pdfs.mapPartial({ status, message ->
            PdfSignBatchResponse.Item(status = status, message = message)
        }) { pdf ->
            val itemRequest = PdfSignRequest().apply {
                this.pdf = pdf
                this.signers = request.signers
                this.isWithTsp = request.isWithTsp
                this.tsaPolicy = request.tsaPolicy
            }
            PdfSignBatchResponse.Item(pdf = sign(itemRequest).pdf)
        }
        return PdfSignBatchResponse(results = items)
    }

    /**
     * Batch-верификация PDF: каждый PDF проверяется независимо.
     */
    fun verifyBatch(request: PdfVerifyBatchRequest): PdfVerifyBatchResponse {
        val items = request.pdfs.mapPartial({ status, message ->
            PdfVerificationResponse(valid = false, status = status, message = message)
        }) { pdf ->
            verify(PdfVerifyRequest().apply {
                this.pdf = pdf
                this.revocationCheck = request.revocationCheck
            })
        }
        return PdfVerifyBatchResponse(results = items)
    }

    /**
     * Verifies digital signatures in a PDF document.
     */
    fun verify(
        pdfVerifyRequest: PdfVerifyRequest,
        /**
         * Вызывается для каждого подписанта до проверки доверия: получает
         * сертификат и момент, на который он проверяется (genTime метки, если
         * она валидна). Позволяет заранее прикрепить вердикты по вшитому в
         * документ материалу — тогда `attachValidationData` за ними в сеть не
         * пойдёт. По умолчанию ничего не делает.
         */
        prepare: (CertificateWrapper, Date) -> Unit = { _, _ -> },
    ): PdfVerificationResponse {
        warnIfRevocationDisabled(
            pdfVerifyRequest.checkOcsp,
            pdfVerifyRequest.checkCrl,
        )
        try {
            val pdfBytes = decodePdfBase64(pdfVerifyRequest.pdf)

            loadPdf(pdfBytes).use { document ->
                val signatures = document.signatureDictionaries
                if (signatures.isEmpty()) {
                    throw NoSignaturesFoundException("PDF document contains no digital signatures")
                }

                val fileLength = pdfBytes.size
                val signerInfos = mutableListOf<PdfSignerInfo>()
                var allValid = true
                var wholeDocumentCovered = false

                for (signature in signatures) {
                    // PAdES / ISO 32000-1 §12.8.1: подпись защищает только байты
                    // своего /ByteRange. Если ByteRange не доходит до EOF —
                    // после подписанной ревизии дописан incremental update,
                    // который никто не подписывал.
                    val coversWhole = signatureCoversWholeDocument(signature, fileLength)
                    if (coversWhole) wholeDocumentCovered = true

                    val signerInfo = verifySignature(signature, pdfVerifyRequest, pdfBytes, coversWhole, prepare)
                    signerInfos.add(signerInfo)
                    if (!signerInfo.isValid) allValid = false
                }

                // Документ цел, только если хотя бы одна подпись покрывает его
                // целиком: для multi-sign это последняя подпись (она подписывает
                // и предыдущие ревизии).
                //
                // Единственное исключение — хвост, добавляющий только данные для
                // проверки (`/DSS` уровня PAdES-LT) и невидимые поля подписи:
                // по стандарту он дописывается инкрементально уже после
                // подписания. Отличаем его от дописанного содержимого разбором
                // хвоста, а не по факту его наличия (см. PdfIncrementalUpdate).
                val coverageAcceptable = wholeDocumentCovered ||
                    PdfIncrementalUpdate.coverageAcceptable(pdfBytes)
                if (!coverageAcceptable) {
                    log.warn("PDF has signatures but none covers the whole document — content appended after signing")
                }

                return PdfVerificationResponse(
                    valid = allValid && coverageAcceptable,
                    signers = signerInfos,
                )
            }
        } catch (e: ApplicationException) {
            // Нет подписей (404) и неразборчивый документ (400) — не наш сбой.
            throw e
        } catch (e: Exception) {
            throw ServerException("Error verifying PDF: ${e.message}", e)
        }
    }

    /**
     * PAdES / ISO 32000-1 §12.8.1: подпись покрывает весь документ, только если
     * её `/ByteRange` начинается с 0 и доходит до конца файла, оставляя
     * единственную дыру под `/Contents`. Любой неподписанный хвост (incremental
     * update после подписания) делает результат false.
     */
    private fun signatureCoversWholeDocument(signature: PDSignature, fileLength: Int): Boolean {
        val byteRange = signature.byteRange ?: return false
        if (byteRange.size != 4) return false
        val (start1, len1, start2, len2) = byteRange
        // Валидный ByteRange: [0, a, b, c], где дыра [a, b) — это /Contents.
        if (start1 != 0 || len1 < 0 || len2 < 0 || start2 < len1) return false
        val coveredEnd = start2.toLong() + len2.toLong()
        return coveredEnd == fileLength.toLong()
    }

    /**
     * Verifies a single PDSignature using the original PDF bytes and CertificateService.
     */
    private fun verifySignature(
        signature: PDSignature,
        pdfVerifyRequest: PdfVerifyRequest,
        originalPdfBytes: ByteArray,
        coversWholeDocument: Boolean,
        prepare: (CertificateWrapper, Date) -> Unit = { _, _ -> },
    ): PdfSignerInfo {
        if (isDocumentTimestamp(signature)) {
            return verifyDocumentTimestamp(signature, pdfVerifyRequest, originalPdfBytes, coversWholeDocument)
        }

        try {
            // 1) Extract raw CMS (the /Contents) and the signed content (ByteRange)
            val signatureContent = signature.contents
            if (signatureContent == null || signatureContent.isEmpty()) {
                return PdfSignerInfo(isValid = false, reason = "Empty signature contents")
            }

            val signedContent = originalPdfBytes.inputStream().use { signature.getSignedContent(it) }

            // 2) Parse CMS and iterate signer infos
            val signedData = CMSSignedData(CMSProcessableByteArray(signedContent), signatureContent)
            @Suppress("UNCHECKED_CAST")
            val signers = signedData.signerInfos.signers as Collection<SignerInformation>
            val certStore = signedData.getCertificatesAndCRLs("Collection", KalkanProvider.PROVIDER_NAME)
            val withOcsp = pdfVerifyRequest.checkOcsp
            val withCrl = pdfVerifyRequest.checkCrl
            val now = Date()

            // Ищем первого полностью валидного подписанта. Непригодный signer →
            // пробуем следующего; в ответе — ПОСЛЕДНЯЯ попытка, даже провальная:
            // сертификат и вердикт по нему нужны и тогда, когда не сошлась
            // подпись или метка, иначе причину отказа не назвать.
            var reported: PdfSignerAttempt? = null
            for (si in signers) {
                val attempt = verifyPdfSigner(si, certStore, withOcsp, withCrl, now, prepare) ?: continue
                reported = attempt
                if (attempt.valid) break
            }

            return PdfSignerInfo(
                isValid = reported?.valid == true,
                reason = signature.reason,
                location = signature.location,
                contactInfo = signature.contactInfo,
                signDate = signature.signDate?.time,
                certificate = reported?.let { it.certificate.toCertificateInfo(it.validationDate, withOcsp, withCrl) },
                // Keep your current semantics:
                // - signatureAlgorithm shows PDF SubFilter (structure-level)
                // - digestAlgorithm shows CMS digest OID (crypto-level)
                signatureAlgorithm = signature.subFilter,
                digestAlgorithm = reported?.digest ?: "unknown",
                coversWholeDocument = coversWholeDocument,
                signatureIntact = reported?.intact,
                timestampVerified = reported?.timestampVerified,
            )
        } catch (e: Exception) {
            log.error("Error verifying signature", e)
            return PdfSignerInfo(isValid = false, reason = "Verification error: ${e.message}")
        }
    }

    private fun isDocumentTimestamp(signature: PDSignature): Boolean =
        "DocTimeStamp" == signature.cosObject.getNameAsString(COSName.TYPE)

    /**
     * Проверяет документную метку времени.
     *
     * Раньше она шла общим путём и падала с «content hash found in signed
     * attributes different»: в её `/Contents` лежит токен RFC 3161, чьи
     * подписанные атрибуты описывают TSTInfo, а не байты `/ByteRange`. То есть
     * ошибка была не в документе, а в том, что мы проверяли метку как подпись —
     * и валидный LTA-документ объявлялся недействительным.
     */
    private fun verifyDocumentTimestamp(
        signature: PDSignature,
        pdfVerifyRequest: PdfVerifyRequest,
        originalPdfBytes: ByteArray,
        coversWholeDocument: Boolean,
    ): PdfSignerInfo = try {
        val token = CMSSignedData(signature.getContents(originalPdfBytes))
        val covered = signature.getSignedContent(originalPdfBytes)
        val info = tspService.verify(
            token, covered, pdfVerifyRequest.checkOcsp, pdfVerifyRequest.checkCrl,
        )

        PdfSignerInfo(
            isValid = info != null,
            reason = if (info == null) "Document timestamp failed verification" else null,
            signDate = info?.genTime,
            signatureAlgorithm = signature.subFilter,
            coversWholeDocument = coversWholeDocument,
            documentTimestamp = true,
        )
    } catch (e: Exception) {
        log.warn("Cannot verify the document timestamp: {}", e.message)
        PdfSignerInfo(
            isValid = false,
            reason = "Document timestamp error: ${e.message}",
            signatureAlgorithm = signature.subFilter,
            coversWholeDocument = coversWholeDocument,
            documentTimestamp = true,
        )
    }

    private data class PdfSignerAttempt(
        val valid: Boolean,
        val certificate: CertificateWrapper,
        val validationDate: Date,
        val digest: String?,
        /** Значение подписи сошлось с ключом сертификата и с содержимым. */
        val intact: Boolean,
        /** Метка времени подписи: `null` — не заявлена, `false` — заявлена, но не прошла. */
        val timestampVerified: Boolean?,
    )

    /**
     * Попытка проверить одного CMS-подписанта PDF. `null` — у подписанта нет
     * сертификата в контейнере: проверять нечем, цикл пробует следующего.
     * Иначе результат с флагом [PdfSignerAttempt.valid]: true — крипто, метка и
     * доверие в порядке.
     *
     * Несошедшаяся подпись и непрошедшая метка — тоже результат, а не `null`:
     * раньше такой подписант пропадал из ответа вместе с сертификатом, и слой
     * AdES видел «сертификата нет» (NO_SIGNING_CERTIFICATE_FOUND) там, где на
     * деле не сошлась криптография или не доверена TSA.
     */
    private fun verifyPdfSigner(
        si: SignerInformation,
        certStore: CertStore,
        withOcsp: Boolean,
        withCrl: Boolean,
        now: Date,
        prepare: (CertificateWrapper, Date) -> Unit = { _, _ -> },
    ): PdfSignerAttempt? {
        val certCollection = certStore.getCertificates(si.sid)
        if (certCollection == null || certCollection.isEmpty()) return null
        val x509 = certCollection.iterator().next() as X509Certificate

        // Криптопроверка подписи CMS через Kalkan. Несовпадение дайджеста
        // содержимого Kalkan сообщает не `false`, а CMSException («content hash
        // found in signed attributes different») — это тоже несошедшаяся подпись.
        val intact = try {
            si.verify(x509.publicKey, KalkanProvider.PROVIDER_NAME)
        } catch (e: CMSException) {
            log.warn("PDF signature does not verify: {}", e.message)
            false
        }

        // CAdES-T: при валидной TSP-метке её genTime — "момент истины" для срока
        // действия cert'а (RFC 5126). TSP заявлен, но не прошёл → подпись невалидна.
        // Над несошедшейся подписью метку не проверяем: она её не спасёт.
        var validationDate = now
        var timestampVerified: Boolean? = null
        if (intact) {
            val verifiedTsp = extractAndVerifyTsp(si, withOcsp, withCrl)
            when {
                verifiedTsp != null && verifiedTsp.genTime != null -> {
                    validationDate = verifiedTsp.genTime
                    timestampVerified = true
                }
                tspService.hasTimestampAttribute(si) -> {
                    log.warn("PDF signer has TSP attribute but verification failed")
                    timestampVerified = false
                }
            }
        }

        // Trust + revocation. Проверяем и у несошедшейся подписи: без вердикта
        // по сертификату «подпись испорчена» не отличить от «сертификат не
        // доверен».
        val certificateWrapper = CertificateWrapper(x509)
        // Момент проверки уже вычислен выше — отдаём его наружу вместе с
        // сертификатом: слою AdES не нужно выводить POE во второй раз.
        prepare(certificateWrapper, validationDate)
        certificateService.attachValidationData(certificateWrapper, withOcsp, withCrl)
        val certificateValid =
            certificateWrapper.isValid(validationDate, withOcsp, withCrl, requireSigningKeyUsage = true)

        val valid = intact && timestampVerified != false && certificateValid
        val digest = if (valid) runCatching { si.digestAlgOID }.getOrNull() else null
        return PdfSignerAttempt(valid, certificateWrapper, validationDate, digest, intact, timestampVerified)
    }

    /**
     * Извлекает TSP-токен из unsigned attributes подписанта и прогоняет через
     * [TspService.verify]. Возвращает информацию о метке, только если все
     * проверки прошли (подпись TSA, messageImprint, EKU, валидность цепочки
     * TSA на genTime).
     */
    private fun extractAndVerifyTsp(si: SignerInformation, checkOcsp: Boolean, checkCrl: Boolean): TimeStampTokenInfo? = try {
        tspService.extractTimestampToken(si)?.let { tspService.verify(it, si.signature, checkOcsp, checkCrl) }
    } catch (e: Exception) {
        log.warn("Failed to extract/verify TSP from PDF signer: {}", e.message)
        null
    }

    /**
     * Custom signature interface for PDFBox.
     */
    private inner class PdfSignatureInterface(
        private val keyStoreWrapper: KeyStoreWrapper,
        private val withTsp: Boolean,
        private val tsaPolicy: TsaPolicy?,
    ) : SignatureInterface {

        @Throws(IOException::class)
        override fun sign(content: InputStream): ByteArray {
            try {
                val cert = keyStoreWrapper.certificate.x509Certificate
                val privateKey = keyStoreWrapper.privateKey

                val contentBytes = content.readBytes()

                val generator = CMSSignedDataGenerator()
                // Add signer using the same pattern as CmsService
                generator.addSigner(
                    privateKey, cert,
                    getDigestAlgorithmOidBYSignAlgorithmOid(cert.sigAlgOID),
                )

                val certStore = CertStore.getInstance(
                    "Collection",
                    CollectionCertStoreParameters(listOf(cert)),
                    KalkanProvider.PROVIDER_NAME,
                )
                generator.addCertificatesAndCRLs(certStore)

                var signedData = generator.generate(
                    CMSProcessableByteArray(contentBytes), false, KalkanProvider.PROVIDER_NAME,
                )

                if (withTsp) {
                    val useTsaPolicy = tsaPolicy?.policyId ?: TsaPolicy.TSA_GOST2015_POLICY.policyId

                    val newSigners = signedData.signerInfos.signers.map { signer ->
                        tspService.addTspToSigner(signer as SignerInformation, cert, useTsaPolicy)
                    }

                    signedData = CMSSignedData.replaceSigners(signedData, SignerInformationStore(newSigners))
                }

                return signedData.encoded
            } catch (e: Exception) {
                log.error("Error creating signature", e)
                throw IOException("Error creating signature", e)
            }
        }
    }

    companion object {
        private val log = LoggerFactory.getLogger(PdfService::class.java)
    }
}
