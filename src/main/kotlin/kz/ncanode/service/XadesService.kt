package kz.ncanode.service

import kz.gov.pki.kalkan.jce.provider.KalkanProvider
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedData
import kz.gov.pki.kalkan.jce.provider.cms.SignerInformation
import kz.gov.pki.kalkan.util.encoders.Hex
import kz.ncanode.ades.AdesVerdict
import kz.ncanode.ades.XadesInspector
import kz.ncanode.ades.XadesQualifyingProperties
import kz.ncanode.dto.ades.AdesLevel
import java.util.Date
import kz.ncanode.dto.ades.SignaturePackaging
import kz.ncanode.dto.ades.XadesSignatureInfo
import kz.ncanode.dto.request.XadesExtendRequest
import kz.ncanode.dto.request.XadesSignBatchRequest
import kz.ncanode.dto.request.XadesSignRequest
import kz.ncanode.dto.request.XadesVerifyBatchRequest
import kz.ncanode.dto.request.XadesVerifyRequest
import kz.ncanode.dto.response.XadesResponse
import kz.ncanode.dto.response.XadesSignBatchResponse
import kz.ncanode.dto.response.XadesVerificationBatchResponse
import kz.ncanode.dto.response.XadesVerificationResponse
import kz.ncanode.dto.tsp.TsaPolicy
import kz.ncanode.dto.tsp.TspInfo
import kz.ncanode.exception.ApplicationException
import kz.ncanode.exception.ClientException
import kz.ncanode.exception.NoSignaturesFoundException
import kz.ncanode.exception.ServerException
import kz.ncanode.util.getDigestAlgorithmOidBYSignAlgorithmOid
import kz.ncanode.util.getHashingAlgorithmByOID
import kz.ncanode.util.getTspHashAlgorithmByOid
import kz.ncanode.util.mapPartial
import kz.ncanode.wrapper.DocumentWrapper
import kz.ncanode.wrapper.KalkanWrapper
import kz.ncanode.wrapper.KeyStoreWrapper
import kz.ncanode.wrapper.XMLSignatureWrapper
import org.apache.xml.security.signature.ObjectContainer
import org.apache.xml.security.transforms.Transforms
import org.apache.xml.security.transforms.params.XPath2FilterContainer
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service
import org.w3c.dom.Element
import java.security.cert.X509Certificate
import java.util.UUID

/**
 * Подпись XAdES по ETSI EN 319 132-1.
 *
 * От `/xml/sign` отличается принципиально: там обычный XMLDSIG, здесь —
 * профиль AdES, где подпись дополнительно накрывает `SignedProperties` со
 * временем подписи и привязкой к сертификату. Существующий `/xml/sign`
 * не легаси и продолжает работать как раньше.
 *
 * Реализованы уровни B, T, LT и LTA и вкладывание подписи в документ
 * (ENVELOPED) — основной сценарий для XML-документооборота РК. Прочие
 * размещения отклоняются явно.
 */
@Service
class XadesService(
    private val kalkanWrapper: KalkanWrapper,
    private val tspService: TspService,
    private val xmlService: XmlService,
    private val validationDataService: ValidationDataService,
    private val certificateService: CertificateService,
) {

    /**
     * Режим `multiSignable` по умолчанию (`NCANODE_XADES_MULTI_SIGNABLE`):
     * ссылка на документ исключает **все** подписи, а не только свою.
     *
     * Обычный `enveloped-signature` вырезает из покрытия только ту подпись,
     * которая его содержит. Поэтому вторая подпись, добавленная позже, попадает
     * в покрытие первой и ломает её дайджест — если проверяющий не умеет
     * снимать более поздние подписи, как это делаем мы (валидатор НУЦ не
     * умеет). В режиме `multiSignable` документ с несколькими подписями
     * проверяется «в лоб».
     *
     * Форма та же, что у одноимённого параметра NCALayer: XPath Filter 2.0
     * `subtract` над `/descendant::ds:Signature`. Выключен по умолчанию, как и
     * у NCALayer; запрос может задать режим явно ([XadesSignRequest.multiSignable]).
     */
    @field:Value("\${ncanode.xades.multiSignable:false}")
    private var multiSignableByDefault: Boolean = false

    fun sign(request: XadesSignRequest): XadesResponse {
        requirePackagingSupported(request.packaging)

        return try {
            val document = DocumentWrapper(request.xml)

            val keyStores = kalkanWrapper.read(request.signers)
            // п. 4 Правил №500/НҚ, если проверка включена конфигурацией.
            keyStores.forEach { certificateService.ensureSignerCertificateUsable(it.certificate) }
            if (request.packaging == SignaturePackaging.ENVELOPING) {
                // Корень документа один, и им становится подпись — второй
                // подписи там просто негде разместиться.
                if (keyStores.size > 1) {
                    throw ClientException("ENVELOPING packaging supports a single signer")
                }
                envelopeSignature(document, keyStores.first(), request.level, request.tsaPolicy)
            } else {
                val multiSignable = multiSignableFor(document, request.multiSignable, keyStores.size)
                for (keyStore in keyStores) {
                    appendSignature(document, keyStore, request.level, request.tsaPolicy, multiSignable)
                }
            }

            XadesResponse(xml = document.toString(), level = request.level)
        } catch (e: ApplicationException) {
            throw e
        } catch (e: Exception) {
            throw ServerException("Error signing XAdES: ${e.message}", e)
        }
    }

    /**
     * Повышает уровень готовых подписей, не подписывая заново.
     *
     * Ключ не нужен: всё, что добавляют уровни выше B, живёт в неподписанных
     * свойствах. Поднимаются все подписи документа сразу — уровень документа
     * определяется слабейшей.
     */
    fun extend(request: XadesExtendRequest): XadesResponse {
        return try {
            val document = DocumentWrapper(request.xml)
            val provider = kalkanWrapper.kalkanProvider
            val signatures = signatureElements(document)
            if (signatures.isEmpty()) {
                throw NoSignaturesFoundException("XML document contains no signatures")
            }

            val current = signatures.minOfOrNull { element ->
                XadesInspector.inspect(
                    element,
                    XMLSignatureWrapper(element).certificate?.x509Certificate,
                    provider,
                ).level.ordinal
            }?.let { AdesLevel.entries[it] }
            if (current != null && current.isAtLeast(request.level)) {
                throw ClientException(
                    "Signature is already at level $current, nothing to extend to ${request.level}",
                )
            }

            for (element in signatures) {
                extendSignature(document, element, request.level, request.tsaPolicy)
            }

            XadesResponse(xml = document.toString(), level = request.level)
        } catch (e: ApplicationException) {
            throw e
        } catch (e: Exception) {
            throw ServerException("Error extending XAdES: ${e.message}", e)
        }
    }

    /**
     * Достраивает одной подписи то, чего ей не хватает до [level].
     *
     * Уже имеющееся не трогаем: чужую метку времени нельзя ни заменить, ни
     * продублировать — она свидетельствует о моменте, которого мы не наблюдали.
     */
    private fun extendSignature(
        document: DocumentWrapper,
        signatureElement: Element,
        level: AdesLevel,
        tsaPolicy: TsaPolicy?,
    ) {
        val certificate = XMLSignatureWrapper(signatureElement).certificate?.x509Certificate
            ?: throw ClientException("Signature has no certificate in KeyInfo")
        val qualifyingProperties = qualifyingPropertiesOf(signatureElement)
            ?: throw ClientException("Signature has no XAdES qualifying properties and cannot be extended")

        val facts = XadesInspector.inspect(signatureElement, certificate, kalkanWrapper.kalkanProvider)

        if (level.isAtLeast(AdesLevel.T) && !facts.level.isAtLeast(AdesLevel.T)) {
            appendSignatureTimeStamp(signatureElement, qualifyingProperties, certificate, tsaPolicy)
        }
        if (level.isAtLeast(AdesLevel.LT) && !facts.level.isAtLeast(AdesLevel.LT)) {
            appendValidationData(document.document, qualifyingProperties, certificate)
        }
        if (level.isAtLeast(AdesLevel.LTA)) {
            appendArchiveTimeStamp(signatureElement, qualifyingProperties, certificate, tsaPolicy)
        }
    }

    private fun qualifyingPropertiesOf(signatureElement: Element): Element? {
        val nodes = signatureElement.getElementsByTagNameNS(
            XadesQualifyingProperties.XADES_NAMESPACE,
            "QualifyingProperties",
        )
        return nodes.item(0) as? Element
    }

    /**
     * Добавляет одну XAdES-подпись в документ.
     *
     * Порядок важен: `QualifyingProperties` должны оказаться в DOM до вызова
     * `sign()` — дайджесты обеих ссылок считаются именно в этот момент.
     * Объект с ними попадает внутрь `ds:Signature`, поэтому enveloped-трансформ
     * исключает его из ссылки на сам документ, и рекурсии не возникает.
     */

    /**
     * Batch-подпись: каждый XML подписывается независимо общим набором
     * signer'ов до общего уровня. Ошибка на одном документе не валит
     * остальные — она в `results[n].status`.
     */
    fun signBatch(request: XadesSignBatchRequest): XadesSignBatchResponse {
        val items = request.xmls.mapPartial({ status, message ->
            XadesSignBatchResponse.Item(status = status, message = message)
        }) { xml ->
            val response = sign(
                XadesSignRequest().apply {
                    this.xml = xml
                    this.signers = request.signers
                    this.level = request.level
                    this.packaging = request.packaging
                    this.tsaPolicy = request.tsaPolicy
                    this.multiSignable = request.multiSignable
                },
            )
            XadesSignBatchResponse.Item(xml = response.xml, level = response.level)
        }
        return XadesSignBatchResponse(results = items)
    }

    /** Batch-проверка: каждый XML проверяется независимо с общими флагами. */
    fun verifyBatch(request: XadesVerifyBatchRequest): XadesVerificationBatchResponse {
        val items = request.xmls.mapPartial({ status, message ->
            XadesVerificationResponse(valid = false, status = status, message = message)
        }) { xml ->
            verify(
                XadesVerifyRequest().apply {
                    this.xml = xml
                    revocationCheck = request.revocationCheck
                },
            )
        }
        return XadesVerificationBatchResponse(results = items)
    }

    private fun appendSignature(
        document: DocumentWrapper,
        keyStore: KeyStoreWrapper,
        level: AdesLevel,
        tsaPolicy: TsaPolicy?,
        multiSignable: Boolean,
    ) {
        val certificate = keyStore.certificate
        val x509 = certificate.x509Certificate

        val signature = XMLSignatureWrapper(document.document, certificate.signAlgorithmId, CANONICALIZATION)
        val xmlSignature = signature.xmlSignature

        val signatureId = "sig-${UUID.randomUUID()}"
        xmlSignature.setId(signatureId)
        document.documentElement.appendChild(xmlSignature.element)

        val transforms = Transforms(document.document).apply {
            if (multiSignable) {
                addTransform(Transforms.TRANSFORM_XPATH2FILTER, subtractSignaturesFilter(document.document))
            } else {
                addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE)
            }
            addTransform(CANONICALIZATION)
        }
        val dataReferenceId = "$signatureId-ref0"
        xmlSignature.addDocument("", transforms, certificate.hashAlgorithmId, dataReferenceId, null)
        xmlSignature.addKeyInfo(x509)

        val signedPropertiesId = "$signatureId-signedprops"
        val qualifyingProperties = XadesQualifyingProperties.build(
            document = document.document,
            certificate = x509,
            signatureId = signatureId,
            signedPropertiesId = signedPropertiesId,
            dataReferenceId = dataReferenceId,
            digestUri = certificate.hashAlgorithmId,
            digestOid = getDigestAlgorithmOidBYSignAlgorithmOid(x509.sigAlgOID),
            provider = kalkanWrapper.kalkanProvider,
        )
        val container = ObjectContainer(document.document)
        container.appendChild(qualifyingProperties)
        xmlSignature.appendObject(container)

        // Вторая ссылка — на сами свойства: именно она делает время подписи и
        // привязку к сертификату частью подписанного, а не декорацией.
        val propertiesTransforms = Transforms(document.document).apply { addTransform(CANONICALIZATION) }
        xmlSignature.addDocument(
            "#$signedPropertiesId",
            propertiesTransforms,
            certificate.hashAlgorithmId,
            null,
            XadesQualifyingProperties.SIGNED_PROPERTIES_TYPE,
        )

        signature.sign(keyStore.privateKey)

        if (level.isAtLeast(AdesLevel.T)) {
            appendSignatureTimeStamp(xmlSignature.element, qualifyingProperties, x509, tsaPolicy)
        }
        if (level.isAtLeast(AdesLevel.LT)) {
            appendValidationData(document.document, qualifyingProperties, x509)
        }
        if (level.isAtLeast(AdesLevel.LTA)) {
            appendArchiveTimeStamp(xmlSignature.element, qualifyingProperties, x509, tsaPolicy)
        }
    }

    /**
     * Ставит архивную метку времени — уровень LTA.
     *
     * Считается по всей подписи вместе с уже добавленными свойствами, поэтому
     * вызывается последней: метка фиксирует ту картину, которая сложилась к
     * этому моменту.
     *
     * Рядом кладётся материал для проверки самой метки. Он собирается
     * best-effort: если цепочки TSA нет в нашем бандле, метка от этого не
     * становится недействительной, просто её проверка позже потребует сети.
     */
    private fun appendArchiveTimeStamp(
        signatureElement: Element,
        qualifyingProperties: Element,
        certificate: X509Certificate,
        tsaPolicy: TsaPolicy?,
    ) {
        val policyId = (tsaPolicy ?: TsaPolicy.TSA_GOST2015_POLICY).policyId
        val digestOid = getTspHashAlgorithmByOid(certificate.sigAlgOID)
        val token = tspService.create(
            XadesInspector.archiveTimestampInput(signatureElement),
            digestOid,
            policyId,
        )

        val document = signatureElement.ownerDocument
        val properties = XadesQualifyingProperties.unsignedSignatureProperties(qualifyingProperties)
        properties.appendChild(
            XadesQualifyingProperties.archiveTimeStamp(document, token.encoded, CANONICALIZATION),
        )

        timestampAuthorityMaterial(token)?.let { data ->
            properties.appendChild(
                XadesQualifyingProperties.timeStampValidationData(
                    document, data.certificates, data.crls, data.ocspResponses,
                ),
            )
        }
    }

    /** Цепочка и отзыв для сертификата TSA; null, если собрать не удалось. */
    private fun timestampAuthorityMaterial(
        token: kz.gov.pki.kalkan.tsp.TimeStampToken,
    ): ValidationDataService.ValidationData? = try {
        val tokenCms = CMSSignedData(token.encoded)
        val tsaSigner = tokenCms.signerInfos.signers.first() as SignerInformation
        val tsaCertificate = tokenCms.getCertificatesAndCRLs("Collection", KalkanProvider.PROVIDER_NAME)
            .getCertificates(tsaSigner.sid)
            .filterIsInstance<X509Certificate>()
            .firstOrNull()
        tsaCertificate?.let { validationDataService.collect(it) }
    } catch (e: Exception) {
        log.warn("Cannot collect the TSA validation material: {}", e.message)
        null
    }

    /**
     * Встраивает цепочку и данные об отзыве — уровень LT.
     *
     * Как и метка времени, они кладутся в `UnsignedSignatureProperties`,
     * которые не покрыты ни одной `ds:Reference`, поэтому уже поставленная
     * подпись остаётся валидной.
     *
     * Материал собирается на текущий момент; для повышения уровня у старой
     * подписи (extend) момент сбора должен задаваться отдельно.
     */
    private fun appendValidationData(
        document: org.w3c.dom.Document,
        qualifyingProperties: Element,
        certificate: X509Certificate,
    ) {
        val data = validationDataService.collect(certificate)
        val properties = XadesQualifyingProperties.unsignedSignatureProperties(qualifyingProperties)

        properties.appendChild(XadesQualifyingProperties.certificateValues(document, data.certificates))
        if (data.crls.isNotEmpty() || data.ocspResponses.isNotEmpty()) {
            properties.appendChild(
                XadesQualifyingProperties.revocationValues(document, data.crls, data.ocspResponses),
            )
        }
    }

    /**
     * Добавляет метку времени поверх готовой подписи.
     *
     * Метка кладётся в `UnsignedSignatureProperties`, которые не покрыты ни
     * одной `ds:Reference` — поэтому подпись от этого не ломается. Накрывает
     * метка канонизированный `ds:SignatureValue`, то есть доказывает, что
     * подпись существовала не позже genTime.
     */
    private fun appendSignatureTimeStamp(
        signatureElement: Element,
        qualifyingProperties: Element,
        certificate: X509Certificate,
        tsaPolicy: TsaPolicy?,
    ) {
        val policyId = (tsaPolicy ?: TsaPolicy.TSA_GOST2015_POLICY).policyId
        val token = tspService.create(
            XadesInspector.timestampedBytes(signatureElement),
            getTspHashAlgorithmByOid(certificate.sigAlgOID),
            policyId,
        )
        val properties = XadesQualifyingProperties.unsignedSignatureProperties(qualifyingProperties)
        properties.appendChild(
            XadesQualifyingProperties.signatureTimeStamp(
                signatureElement.ownerDocument,
                token.encoded,
                CANONICALIZATION,
            ),
        )
    }

    /**
     * Проверяет XAdES и сообщает уровень.
     *
     * Криптография, покрытие документа, цепочка и отзыв берутся из
     * [XmlService.verify] — дублировать их незачем. Здесь добавляется
     * AdES-специфика: заявленный уровень, сверка привязки к сертификату и
     * проверка метки времени.
     */
    fun verify(request: XadesVerifyRequest): XadesVerificationResponse {
        val revocationRequested = request.checkOcsp || request.checkCrl
        val provider = kalkanWrapper.kalkanProvider

        // Что подтвердилось по каждой подписи — заполняется на ходу, пока
        // XmlService идёт по подписям.
        val embeddedUsed = mutableMapOf<Element, Boolean>()
        // Вердикт по каждой подписи: XmlService разбирает свою копию документа,
        // поэтому сопоставляем по серийнику сертификата, как и вшитый материал.
        val signatureValidBySerial = mutableMapOf<String, Boolean>()

        val base = xmlService.verify(
            request.xml,
            request.checkOcsp,
            request.checkCrl,
            prepare = { certificate, element ->
                if (revocationRequested) {
                    val material = try {
                        XadesInspector.embeddedMaterial(element)
                    } catch (e: Exception) {
                        log.warn("Cannot read the embedded validation data: {}", e.message)
                        null
                    }
                    if (material != null && (material.crls.isNotEmpty() || material.ocspResponses.isNotEmpty())) {
                        // Момент проверки — доказанное время существования подписи.
                        val at = proofOfExistence(element) ?: Date()
                        embeddedUsed[element] = validationDataService.attachEmbedded(
                            certificate, material.crls, material.ocspResponses, at,
                        )
                    }
                }
            },
            onSignature = { element, signatureValid ->
                XMLSignatureWrapper(element).certificate?.x509Certificate?.let {
                    signatureValidBySerial[it.serialNumber.toString(16)] = signatureValid
                }
            },
        )

        // Сопоставляем по серийнику: XmlService перебирает подписи с конца.
        val certificateInfo = base.signers.filterNotNull().associateBy { it.serialNumber }

        val document = DocumentWrapper(request.xml)
        var valid = base.valid
        val signatures = mutableListOf<XadesSignatureInfo>()

        for (element in signatureElements(document)) {
            val certificate = XMLSignatureWrapper(element).certificate?.x509Certificate
            val facts = XadesInspector.inspect(element, certificate, provider)

            if (!facts.signingCertificateMatches) valid = false

            var tspInfo: TspInfo? = null
            var timestampValid = false
            if (facts.level.isAtLeast(AdesLevel.T)) {
                val timestamp = facts.timestampToken?.let {
                    tspService.verify(
                        it,
                        XadesInspector.timestampedBytes(element),
                        request.checkOcsp,
                        request.checkCrl,
                    )
                }
                if (timestamp == null) {
                    // Уровень заявлен, но не подтверждён — это отказ.
                    valid = false
                } else {
                    timestampValid = true
                    tspInfo = toTspInfo(timestamp)
                }
            }

            // Ключи в embeddedUsed — элементы из ДРУГОГО разбора документа
            // (XmlService парсит свою копию), поэтому сверяем по серийнику.
            val used = embeddedUsed.values.any { it }

            val archiveValid = archiveTimestampsValid(element, request.checkOcsp, request.checkCrl)
            val info = certificate?.let { certificateInfo[it.serialNumber.toString(16)] }
            val verdict = AdesVerdict.of(
                signatureValid = signatureValidBySerial[certificate?.serialNumber?.toString(16)] ?: false,
                certificates = listOfNotNull(info),
                bindingMatches = facts.signingCertificateMatches,
                claimedLevel = facts.level,
                at = proofOfExistence(element),
                revocationRequested = revocationRequested,
                timestampVerified = timestampValid,
                embeddedUsed = used,
                archiveVerified = archiveValid,
            )

            signatures.add(
                XadesSignatureInfo(
                    level = facts.level,
                    verifiedLevel = verifiedLevel(
                        claimed = facts.level,
                        timestamped = timestampValid,
                        embeddedUsed = used,
                        archiveValid = archiveValid,
                    ),
                    validationStatus = verdict.status,
                    subIndication = verdict.subIndication,
                    certificate = info,
                    tsp = tspInfo,
                ),
            )
        }

        val documentVerdict = AdesVerdict.worst(
            signatures.mapNotNull { signature ->
                signature.validationStatus?.let { AdesVerdict.Verdict(it, signature.subIndication) }
            },
        )

        return XadesVerificationResponse(
            valid = valid,
            level = signatures.mapNotNull { it.level }.minByOrNull { it.ordinal },
            verifiedLevel = signatures.mapNotNull { it.verifiedLevel }.minByOrNull { it.ordinal },
            validationStatus = documentVerdict?.status,
            subIndication = documentVerdict?.subIndication,
            signatures = signatures,
        )
    }

    /** Доказанное время существования подписи — genTime её метки, если она есть. */
    private fun proofOfExistence(signatureElement: Element): Date? = try {
        XadesInspector.signatureTimestampToken(signatureElement)
            ?.let { tspService.verify(it, XadesInspector.timestampedBytes(signatureElement), false, false) }
            ?.genTime
    } catch (e: Exception) {
        log.warn("Cannot read the signature timestamp: {}", e.message)
        null
    }

    /**
     * Проверяет архивные метки подписи: для каждой пересчитывает то, что она
     * должна накрывать (свойства до неё самой), и прогоняет через строгую
     * проверку TSP. Меток нет — подтверждать нечего.
     */
    private fun archiveTimestampsValid(
        signatureElement: Element,
        checkOcsp: Boolean,
        checkCrl: Boolean,
    ): Boolean = try {
        val archives = XadesInspector.archiveTimestamps(signatureElement)
        archives.isNotEmpty() && archives.all { archive ->
            val token = XadesInspector.timestampToken(archive)
            if (token == null) {
                false
            } else {
                val input = XadesInspector.archiveTimestampInput(signatureElement, archive)
                tspService.verify(CMSSignedData(token), input, checkOcsp, checkCrl) != null
            }
        }
    } catch (e: Exception) {
        log.warn("Cannot verify the archive timestamp: {}", e.message)
        false
    }

    /**
     * До какого уровня подпись **подтверждена**. Каждая ступень требует своего
     * доказательства: метки времени для T, использованного вшитого материала
     * для LT, проверенной архивной метки для LTA.
     */
    private fun verifiedLevel(
        claimed: AdesLevel,
        timestamped: Boolean,
        embeddedUsed: Boolean,
        archiveValid: Boolean,
    ): AdesLevel = when {
        claimed.isAtLeast(AdesLevel.LTA) && archiveValid && embeddedUsed -> AdesLevel.LTA
        claimed.isAtLeast(AdesLevel.LT) && embeddedUsed -> AdesLevel.LT
        claimed.isAtLeast(AdesLevel.T) && timestamped -> AdesLevel.T
        else -> AdesLevel.B
    }

    private fun signatureElements(document: DocumentWrapper): List<Element> {
        val nodes = document.document.getElementsByTagNameNS(DS_NAMESPACE, "Signature")
        return (0 until nodes.length).map { nodes.item(it) as Element }
    }

    private fun toTspInfo(info: kz.gov.pki.kalkan.tsp.TimeStampTokenInfo): TspInfo = TspInfo(
        serialNumber = String(Hex.encode(info.serialNumber.toByteArray())),
        genTime = info.genTime,
        policy = info.policy,
        tsa = info.tsa?.toString(),
        tspHashAlgorithm = getHashingAlgorithmByOID(info.messageImprintAlgOID),
        hash = String(Hex.encode(info.messageImprintDigest)),
    )

    /**
     * Нереализованное отклоняется явно, а не выполняется «похоже»: клиент,
     * попросивший detached, не должен получить enveloped и считать, что
     * получил заказанное.
     */
    /**
     * Подпись, внутрь которой кладётся сам документ (`ENVELOPING`).
     *
     * Корнем становится `ds:Signature`, а исходный документ переезжает в
     * `ds:Object` и подписывается по ссылке на него. Тот же вид, что у
     * NCALayer в режиме «присоединённая (содержимое внутри)».
     */
    private fun envelopeSignature(
        document: DocumentWrapper,
        keyStore: KeyStoreWrapper,
        level: AdesLevel,
        tsaPolicy: TsaPolicy?,
    ) {
        val certificate = keyStore.certificate
        val x509 = certificate.x509Certificate
        val dom = document.document

        val signature = XMLSignatureWrapper(dom, certificate.signAlgorithmId, CANONICALIZATION)
        val xmlSignature = signature.xmlSignature
        val signatureId = "sig-${UUID.randomUUID()}"
        xmlSignature.setId(signatureId)

        // Документ переезжает внутрь подписи: сначала снимаем его с корня,
        // иначе один узел оказался бы и корнем, и потомком.
        val payload = dom.documentElement
        dom.removeChild(payload)
        dom.appendChild(xmlSignature.element)

        val objectId = "$signatureId-obj0"
        val container = ObjectContainer(dom).apply {
            setId(objectId)
            appendChild(payload)
        }
        xmlSignature.appendObject(container)
        // Ссылка `#objectId` резолвится только если Id объявлен настоящим ID.
        runCatching { container.element.setIdAttribute("Id", true) }

        val dataReferenceId = "$signatureId-ref0"
        val transforms = Transforms(dom).apply { addTransform(CANONICALIZATION) }
        xmlSignature.addDocument(
            "#$objectId",
            transforms,
            certificate.hashAlgorithmId,
            dataReferenceId,
            OBJECT_REFERENCE_TYPE,
        )
        xmlSignature.addKeyInfo(x509)

        val signedPropertiesId = "$signatureId-signedprops"
        val qualifyingProperties = XadesQualifyingProperties.build(
            document = dom,
            certificate = x509,
            signatureId = signatureId,
            signedPropertiesId = signedPropertiesId,
            dataReferenceId = dataReferenceId,
            digestUri = certificate.hashAlgorithmId,
            digestOid = getDigestAlgorithmOidBYSignAlgorithmOid(x509.sigAlgOID),
            provider = kalkanWrapper.kalkanProvider,
        )
        val propertiesContainer = ObjectContainer(dom)
        propertiesContainer.appendChild(qualifyingProperties)
        xmlSignature.appendObject(propertiesContainer)

        val propertiesTransforms = Transforms(dom).apply { addTransform(CANONICALIZATION) }
        xmlSignature.addDocument(
            "#$signedPropertiesId",
            propertiesTransforms,
            certificate.hashAlgorithmId,
            null,
            XadesQualifyingProperties.SIGNED_PROPERTIES_TYPE,
        )

        signature.sign(keyStore.privateKey)

        if (level.isAtLeast(AdesLevel.T)) {
            appendSignatureTimeStamp(xmlSignature.element, qualifyingProperties, x509, tsaPolicy)
        }
        if (level.isAtLeast(AdesLevel.LT)) {
            appendValidationData(dom, qualifyingProperties, x509)
        }
        if (level.isAtLeast(AdesLevel.LTA)) {
            appendArchiveTimeStamp(xmlSignature.element, qualifyingProperties, x509, tsaPolicy)
        }
    }

    /**
     * Режим подписи документа: явный из запроса, иначе — режим подписей, что
     * уже лежат в документе, иначе — конфигурационный.
     *
     * Наследование нужно, чтобы доподписание не выпадало из модели документа:
     * если все прежние подписи выпущены как `multiSignable`, обычная
     * `enveloped`-подпись сломала бы следующую за ней (NCALayer в такой
     * ситуации требует `multiSignable` и от нового подписанта).
     */
    private fun multiSignableFor(document: DocumentWrapper, requested: Boolean?, newSigners: Int): Boolean {
        val existing = signatureElements(document)
        // Неразбираемую подпись считаем обычной: её покрытие мы не знаем, а
        // отказывать в подписании из-за неё раньше было не принято.
        val earlierPlain = existing.count { element ->
            runCatching { XMLSignatureWrapper(element).excludesAllSignatures() }.getOrDefault(false).not()
        }

        if (earlierPlain > 0) {
            // Предупреждение, а не отказ: мы такой документ проверяем, снимая
            // более поздние подписи. Но валидатор НУЦ этого не делает, и для
            // него каждая такая прежняя подпись станет недействительной.
            log.warn(
                "XML document already has {} signature(s) created without multiSignable; " +
                    "adding another one invalidates them for the NCALayer validator",
                earlierPlain,
            )
        }

        // Скобки обязательны: элвис связывает сильнее, чем `||`.
        val multiSignable = requested ?: ((existing.isNotEmpty() && earlierPlain == 0) || multiSignableByDefault)

        if (!multiSignable && newSigners > 1) {
            log.warn(
                "Signing XML by {} signers without multiSignable: every signature but the last " +
                    "will be invalid for the NCALayer validator",
                newSigners,
            )
        }
        return multiSignable
    }

    /**
     * `<dsig-xpath:XPath Filter="subtract">/descendant::ds:Signature</dsig-xpath:XPath>` —
     * та же конструкция, что строит NCALayer, включая явную привязку `ds`.
     */
    private fun subtractSignaturesFilter(document: org.w3c.dom.Document): Element {
        val element = XPath2FilterContainer
            .newInstanceSubtract(document, XMLSignatureWrapper.SUBTRACT_ALL_SIGNATURES_XPATH2)
            .element
        element.setAttributeNS("http://www.w3.org/2000/xmlns/", "xmlns:ds", DS_NAMESPACE)
        return element
    }

    private fun requirePackagingSupported(packaging: SignaturePackaging) {
        if (packaging == SignaturePackaging.DETACHED) {
            throw ClientException("XAdES packaging DETACHED is not supported yet")
        }
    }

    private companion object {
        private val log = org.slf4j.LoggerFactory.getLogger(XadesService::class.java)

        /** Exclusive c14n — та же канонизация, что использует NCALayer. */
        const val CANONICALIZATION = XadesInspector.CANONICALIZATION
        const val DS_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#"

        /** Type ссылки на `ds:Object` — так помечает её и NCALayer. */
        const val OBJECT_REFERENCE_TYPE = "http://www.w3.org/2000/09/xmldsig#Object"
    }
}
