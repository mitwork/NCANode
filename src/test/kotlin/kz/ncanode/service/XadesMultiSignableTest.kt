package kz.ncanode.service

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kz.ncanode.TestResources
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.request.SignerRequest
import kz.ncanode.dto.request.XadesSignRequest
import kz.ncanode.dto.request.XadesVerifyRequest
import kz.ncanode.wrapper.DocumentWrapper
import kz.ncanode.wrapper.XMLSignatureWrapper
import org.apache.xml.security.transforms.Transforms
import org.apache.xml.security.transforms.params.XPath2FilterContainer
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles
import org.w3c.dom.Element

/**
 * Режим `multiSignable` — ссылка исключает из покрытия ВСЕ подписи.
 *
 * Обычный `enveloped-signature` вырезает из покрытия только свою подпись,
 * поэтому добавленная позже вторая подпись попадает в покрытие первой. Мы это
 * переживаем — снимаем более поздние подписи при проверке, — а валидатор НУЦ
 * так не делает и объявляет первую подпись недействительной. Здесь проверяется
 * покрытие, не зависящее от числа подписей, в той же форме, что у NCALayer:
 * XPath Filter 2.0 `subtract` над `/descendant::ds:Signature`.
 *
 * Конфигурационный режим по умолчанию выключен — каждый тест задаёт его
 * запросом либо проверяет наследование от документа.
 */
@SpringBootTest
@ActiveProfiles("test")
class XadesMultiSignableTest(
    @param:Autowired private val xadesService: XadesService,
    @param:Autowired private val xmlService: XmlService,
) : FunSpec({

    val xml = """<?xml version="1.0" encoding="UTF-8"?><document><data>payload</data></document>"""
    val dsNamespace = "http://www.w3.org/2000/09/xmldsig#"

    fun signerRequest(name: String) = SignerRequest().apply {
        key = TestResources.loadAsBase64("p12/$name")
        password = TestResources.P12_PASSWORD
    }

    fun sign(source: String, signer: String, multiSignable: Boolean? = true) = xadesService.sign(
        XadesSignRequest().apply {
            this.xml = source
            this.signers = listOf(signerRequest(signer))
            this.level = AdesLevel.B
            this.multiSignable = multiSignable
        },
    ).xml.shouldNotBeNull()

    fun signatures(signed: String): List<XMLSignatureWrapper> {
        val nodes = DocumentWrapper(signed).document.getElementsByTagNameNS(dsNamespace, "Signature")
        return (0 until nodes.length).map { XMLSignatureWrapper(nodes.item(it) as Element) }
    }

    test("the reference subtracts every signature with XPath Filter 2.0, as NCALayer does") {
        val signed = sign(xml, "individual_valid.p12")
        val document = DocumentWrapper(signed).document

        val transforms = document.getElementsByTagNameNS(dsNamespace, "Transform")
        val algorithms = (0 until transforms.length).map { (transforms.item(it) as Element).getAttribute("Algorithm") }
        // Без enveloped-signature: свою подпись вырезает тот же фильтр.
        algorithms.contains(Transforms.TRANSFORM_XPATH2FILTER) shouldBe true
        algorithms.contains(Transforms.TRANSFORM_ENVELOPED_SIGNATURE) shouldBe false

        val filters = document.getElementsByTagNameNS(XPath2FilterContainer.XPathFilter2NS, "XPath")
        filters.length shouldBe 1
        val filter = filters.item(0) as Element
        filter.getAttribute("Filter") shouldBe "subtract"
        filter.textContent.trim() shouldBe XMLSignatureWrapper.SUBTRACT_ALL_SIGNATURES_XPATH2
        filter.lookupNamespaceURI("ds") shouldBe dsNamespace

        signatures(signed).single().excludesAllSignatures() shouldBe true
    }

    test("a plain signature is not multiSignable") {
        val signed = sign(xml, "individual_valid.p12", multiSignable = false)
        signatures(signed).single().excludesAllSignatures() shouldBe false
    }

    test("a second signature does not break the first one") {
        // Главное свойство режима: покрытие первой подписи не зависит от того,
        // сколько подписей добавят после неё.
        val first = sign(xml, "individual_valid.p12")
        val both = sign(first, "legal_ceo_valid.p12")

        signatures(both).size shouldBe 2

        val result = xadesService.verify(XadesVerifyRequest().apply { this.xml = both })
        result.valid shouldBe true
        result.signatures.size shouldBe 2
    }

    test("each signature verifies on its own, without peeling the later ones") {
        // Проверяющий, который не снимает более поздние подписи (валидатор НУЦ),
        // должен принять обе. Эмулируем его: проверяем документ как есть,
        // подпись за подписью.
        val both = sign(sign(xml, "individual_valid.p12"), "legal_ceo_valid.p12")

        signatures(both).forEach { wrapper ->
            wrapper.certificate.shouldNotBeNull()
            wrapper.check() shouldBe true
            wrapper.coversWholeDocument() shouldBe true
        }

        // И обычный /xml/verify тоже принимает такой документ.
        xmlService.verify(both, checkOcsp = false, checkCrl = false).valid shouldBe true
    }

    test("co-signing a multiSignable document stays multiSignable without asking") {
        // Если подписант не сказал ничего, а документ уже в этой модели,
        // обычная enveloped-подпись сломала бы следующую за ней. NCALayer в
        // этой ситуации требует флаг явно; мы его наследуем.
        val first = sign(xml, "individual_valid.p12")
        val both = sign(first, "legal_ceo_valid.p12", multiSignable = null)

        signatures(both).forEach { it.excludesAllSignatures() shouldBe true }
        signatures(both).forEach { it.check() shouldBe true }
    }

    test("co-signing a plain document does not switch the mode by itself") {
        val first = sign(xml, "individual_valid.p12", multiSignable = false)
        val both = sign(first, "legal_ceo_valid.p12", multiSignable = null)

        signatures(both).forEach { it.excludesAllSignatures() shouldBe false }
        // Наш вердикт от этого не страдает — мы снимаем более поздние подписи.
        xadesService.verify(XadesVerifyRequest().apply { this.xml = both }).valid shouldBe true
    }

    test("a multiSignable signature at level T keeps the coverage and the timestamp") {
        val signed = xadesService.sign(
            XadesSignRequest().apply {
                this.xml = xml
                this.signers = listOf(signerRequest("individual_valid.p12"))
                this.level = AdesLevel.T
                this.multiSignable = true
            },
        ).xml.shouldNotBeNull()
        val both = sign(signed, "legal_ceo_valid.p12")

        val result = xadesService.verify(XadesVerifyRequest().apply { this.xml = both })
        result.valid shouldBe true
        result.signatures.first().verifiedLevel shouldBe AdesLevel.T
    }
})
