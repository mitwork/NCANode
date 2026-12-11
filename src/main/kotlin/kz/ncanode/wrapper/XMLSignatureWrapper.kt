package kz.ncanode.wrapper

import kz.ncanode.exception.ServerException
import org.apache.xml.security.exceptions.XMLSecurityException
import org.apache.xml.security.keys.keyresolver.KeyResolverException
import org.apache.xml.security.signature.Reference
import org.apache.xml.security.signature.XMLSignature
import org.apache.xml.security.signature.XMLSignatureException
import org.apache.xml.security.utils.Constants
import org.apache.xml.security.transforms.Transform
import org.apache.xml.security.transforms.Transforms
import org.apache.xml.security.transforms.params.XPath2FilterContainer
import org.apache.xml.security.utils.XMLUtils
import org.slf4j.LoggerFactory
import org.w3c.dom.DOMException
import org.w3c.dom.Document
import org.w3c.dom.Element
import java.security.PrivateKey

class XMLSignatureWrapper {

    val xmlSignature: XMLSignature

    constructor(signature: Element) {
        xmlSignature = try {
            XMLSignature(signature, "")
        } catch (e: XMLSecurityException) {
            throw ServerException("XML Signature creation error", e)
        }
        registerXadesIds(signature)
        registerDocumentElementId(signature)
    }

    /**
     * Помечает `Id`/`id`/`ID` корневого элемента документа как ID-атрибут.
     *
     * Подпись с `referenceUri = "#<Id корня>"` покрывает документ целиком, как
     * и `URI=""`, но без этой пометки ссылка не резолвится и проверка такой
     * подписи падала. Помечается только корень: ссылка на вложенный элемент
     * — частичное покрытие, и её [coversWholeDocument] всё равно отвергает.
     */
    private fun registerDocumentElementId(signature: Element) {
        val root = signature.ownerDocument?.documentElement ?: return
        for (attribute in DocumentWrapper.ID_ATTRIBUTES) {
            if (root.getAttribute(attribute).isEmpty()) continue
            try {
                root.setIdAttribute(attribute, true)
            } catch (e: DOMException) {
                log.debug("Cannot mark the document element {} as an ID attribute: {}", attribute, e.message)
            }
        }
    }

    /**
     * Помечает `Id`-атрибуты XAdES-свойств как настоящие ID.
     *
     * XAdES-подпись содержит вторую Reference на `xades:SignedProperties` по
     * `URI="#..."`. При разборе чужого XML парсер не знает схемы, поэтому
     * `getElementById` такой элемент не находит, ссылка не резолвится и
     * проверка подписи падает — то есть любая XAdES-подпись (в том числе всё,
     * что выпускает NCALayer) считалась бы невалидной.
     *
     * Делается в конструкторе намеренно: обёртка над уже готовой подписью
     * создаётся только чтобы её проверить, а забытый вызов давал бы не ошибку,
     * а тихий неверный вердикт. Область ограничена поддеревом самой подписи —
     * чужие элементы документа не затрагиваются.
     */
    private fun registerXadesIds(signature: Element) {
        for (namespace in XADES_NAMESPACES) {
            val nodes = signature.getElementsByTagNameNS(namespace, "*")
            for (i in 0 until nodes.length) {
                val element = nodes.item(i) as? Element ?: continue
                if (element.getAttribute("Id").isEmpty()) continue
                try {
                    element.setIdAttribute("Id", true)
                } catch (e: DOMException) {
                    log.debug("Cannot mark {} Id as an ID attribute: {}", element.nodeName, e.message)
                }
            }
        }
    }

    constructor(document: Document, signAlgorithmId: String) {
        xmlSignature = try {
            XMLSignature(document, "", signAlgorithmId)
        } catch (e: XMLSecurityException) {
            throw ServerException("XML Signature creation error", e)
        }
    }

    constructor(document: Document, signAlgorithmId: String, c14nAlgorithmId: String) {
        xmlSignature = try {
            val signatureMethod = XMLUtils.createElementInSignatureSpace(document, "SignatureMethod")
            signatureMethod.setAttributeNS(null, "Algorithm", signAlgorithmId)

            val c14nMethod = XMLUtils.createElementInSignatureSpace(document, "CanonicalizationMethod")
            c14nMethod.setAttributeNS(null, "Algorithm", c14nAlgorithmId)

            XMLSignature(document, "", signatureMethod, c14nMethod)
        } catch (e: XMLSecurityException) {
            log.error("XML Signature creation error", e)
            throw ServerException("XML Signature creation error", e)
        }
    }

    fun sign(privateKey: PrivateKey) {
        try {
            xmlSignature.sign(privateKey)
        } catch (e: XMLSignatureException) {
            log.error("XML Signing error", e)
            throw ServerException("XML Signing error", e)
        }
    }

    /**
     * Сертификат подписанта из `ds:KeyInfo`, если он там есть.
     *
     * `KeyInfo` в подписи необязателен — проверяющий может знать ключ иначе, —
     * и тогда Santuario возвращает `null` вместо исключения. Без явной
     * проверки это давало NPE и ответ 500 там, где честный вердикт — «нет
     * сертификата, проверить нечем».
     */
    val certificate: CertificateWrapper?
        get() = try {
            xmlSignature.keyInfo?.x509Certificate?.let { CertificateWrapper(it) }
        } catch (e: KeyResolverException) {
            null
        }

    fun check(): Boolean = try {
        val cert = certificate ?: return false
        xmlSignature.checkSignatureValue(cert.x509Certificate)
    } catch (e: XMLSignatureException) {
        false
    }

    /**
     * Покрывает ли подпись весь документ (защита от XML Signature Wrapping).
     *
     * `check()` (Santuario `checkSignatureValue`) подтверждает лишь, что
     * дайджесты Reference'ов совпадают с тем, на что они ссылаются — но НЕ что
     * подписан именно тот контент, который потребитель считает подписанным.
     * Атакующий может прислать подпись с `URI="#id"` на безобидный под-элемент
     * (или его обёрнутую копию), оставив реальную нагрузку неподписанной, и
     * получить blanket `valid=true`.
     *
     * Считаем подпись покрывающей весь документ, если есть хотя бы один
     * Reference с пустым URI (whole-document, enveloped — ровно то, что строит
     * наш [DocumentWrapper.createXmlSignature]) и только безопасными
     * трансформами (enveloped-signature + canonicalization). Трансформы вроде
     * XPath/XSLT могут сузить покрытие до под-узла даже при `URI=""`, поэтому
     * любой трансформ вне белого списка дисквалифицирует Reference.
     */
    fun coversWholeDocument(): Boolean = try {
        val signedInfo = xmlSignature.signedInfo
        (0 until signedInfo.length).any { i ->
            val ref = signedInfo.item(i)
            ((ref.uri.isNullOrEmpty() || referencesDocumentElement(ref)) && transformsWholeDocumentSafe(ref)) ||
                coversEnvelopedContent(ref)
        }
    } catch (e: XMLSecurityException) {
        log.warn("Failed to inspect XML signature references for whole-document coverage", e)
        false
    }

    /**
     * Подпись, внутри которой лежит сам документ (`ENVELOPING`): содержимое
     * находится в `ds:Object`, а корень документа — сама подпись.
     *
     * Требование «покрывать весь документ» здесь выполняется иначе: вне подписи
     * ничего нет, поэтому достаточно, чтобы ссылка вела на `ds:Object` этой же
     * подписи. Так подписывает NCALayer в режиме «присоединённая (содержимое
     * внутри)».
     */
    private fun coversEnvelopedContent(reference: Reference): Boolean {
        val signatureElement = xmlSignature.element
        if (signatureElement.ownerDocument?.documentElement !== signatureElement) return false

        val uri = reference.uri ?: return false
        if (!uri.startsWith("#")) return false
        if (!transformsWholeDocumentSafe(reference)) return false

        val objects = signatureElement.getElementsByTagNameNS(Constants.SignatureSpecNS, "Object")
        return (0 until objects.length).any { index ->
            (objects.item(index) as? Element)?.getAttribute("Id") == uri.substring(1)
        }
    }

    /**
     * Ссылка `#id` на корневой элемент документа: с enveloped-трансформом она
     * покрывает то же, что `URI=""`. Так подписывает `/xml/sign` с
     * `referenceUri`, указывающим на корень.
     */
    private fun referencesDocumentElement(reference: Reference): Boolean {
        val uri = reference.uri ?: return false
        if (!uri.startsWith("#") || uri.length == 1) return false
        val id = uri.substring(1)
        val root = xmlSignature.element.ownerDocument?.documentElement ?: return false
        return DocumentWrapper.ID_ATTRIBUTES.any { root.getAttribute(it) == id }
    }

    private fun transformsWholeDocumentSafe(reference: Reference): Boolean = try {
        val transforms = reference.transforms ?: return true
        (0 until transforms.length).all { i ->
            val transform = transforms.item(i)
            transform.uri in ALLOWED_WHOLE_DOC_TRANSFORMS || excludesAllSignatures(transform)
        }
    } catch (e: XMLSecurityException) {
        false
    }

    /**
     * Исключена ли из покрытия хотя бы одной ссылки на весь документ **каждая**
     * подпись, а не только своя, — то есть выпущена ли подпись в режиме
     * `multiSignable`. Такую подпись не ломают подписи, добавленные после неё.
     */
    fun excludesAllSignatures(): Boolean = try {
        val signedInfo = xmlSignature.signedInfo
        (0 until signedInfo.length).any { i ->
            val ref = signedInfo.item(i)
            val transforms = ref.transforms
            ref.uri.isNullOrEmpty() && transforms != null &&
                (0 until transforms.length).any { excludesAllSignatures(transforms.item(it)) }
        }
    } catch (e: XMLSecurityException) {
        false
    }

    /**
     * Трансформ, вырезающий из покрытия **все** подписи, а не только свою.
     *
     * Это единственное исключение из запрета на XPath: произвольное выражение
     * сужает node-set непредсказуемо (XML Signature Wrapping), поэтому
     * сравниваем текст выражения дословно. Смысл у него ровно тот же, что у
     * enveloped-signature, но действует на все подписи сразу — так документ с
     * несколькими подписями остаётся проверяемым для тех, кто не умеет
     * снимать более поздние подписи.
     *
     * Принимаются две формы:
     *  - XPath Filter 2.0 `subtract` с [SUBTRACT_ALL_SIGNATURES_XPATH2] — так
     *    режим `multiSignable` реализует NCALayer, и так же выпускаем мы;
     *  - XPath 1.0 [EXCLUDE_ALL_SIGNATURES_XPATH] — так выпускал наш режим до
     *    того, как стало известно решение НУЦ. Принимаем для уже выпущенных
     *    документов.
     *
     * В обоих случаях префикс `ds` обязан означать пространство имён xmldsig:
     * выражение вычисляется в контексте пространств имён своего элемента, и с
     * `ds`, привязанным к чужому пространству, оно вырезало бы из покрытия
     * произвольные элементы с локальным именем `Signature`.
     */
    private fun excludesAllSignatures(transform: Transform): Boolean = when (transform.uri) {
        Transforms.TRANSFORM_XPATH -> {
            val xpath = singleChild(transform.element, Constants.SignatureSpecNS, "XPath")
            xpath != null && bindsDsToXmldsig(xpath) && normalized(xpath.textContent) == EXCLUDE_ALL_SIGNATURES_XPATH
        }
        Transforms.TRANSFORM_XPATH2FILTER -> {
            val xpath = singleChild(transform.element, XPath2FilterContainer.XPathFilter2NS, "XPath")
            xpath != null && bindsDsToXmldsig(xpath) &&
                xpath.getAttributeNS(null, "Filter") == "subtract" &&
                normalized(xpath.textContent) == SUBTRACT_ALL_SIGNATURES_XPATH2
        }
        else -> false
    }

    /**
     * Единственный дочерний элемент трансформа, и он ожидаемого вида. Второй
     * фильтр (например, `intersect` после `subtract`) меняет итоговый
     * node-set, поэтому всё, кроме ровно одного выражения, отвергается.
     */
    private fun singleChild(parent: Element, namespace: String, localName: String): Element? {
        val children = generateSequence(parent.firstChild) { it.nextSibling }
            .filterIsInstance<Element>()
            .toList()
        val only = children.singleOrNull() ?: return null
        return only.takeIf { it.namespaceURI == namespace && it.localName == localName }
    }

    private fun bindsDsToXmldsig(element: Element): Boolean =
        element.lookupNamespaceURI("ds") == Constants.SignatureSpecNS

    private fun normalized(text: String?): String? = text?.replace(Regex("\\s+"), " ")?.trim()

    companion object {
        private val log = LoggerFactory.getLogger(XMLSignatureWrapper::class.java)

        /** Пространства имён XAdES, в которых встречаются Id-несущие свойства. */
        private val XADES_NAMESPACES = listOf(
            "http://uri.etsi.org/01903/v1.3.2#",
            "http://uri.etsi.org/01903/v1.4.1#",
            "http://uri.etsi.org/01903/v1.1.1#",
        )

        /**
         * Трансформы, не сужающие покрытие Reference'а: enveloped-signature
         * (вырезает саму подпись) + варианты canonicalization. Всё остальное
         * (XPath, XSLT, base64, …) потенциально меняет node-set и не считается
         * покрывающим весь документ.
         */
        /** XPath 1.0, исключающий из покрытия все `ds:Signature` (наша прежняя форма). */
        const val EXCLUDE_ALL_SIGNATURES_XPATH = "not(ancestor-or-self::ds:Signature)"

        /**
         * XPath Filter 2.0 (`Filter="subtract"`), исключающий из покрытия все
         * `ds:Signature`, — форма режима `multiSignable` у NCALayer.
         */
        const val SUBTRACT_ALL_SIGNATURES_XPATH2 = "/descendant::ds:Signature"

        private val ALLOWED_WHOLE_DOC_TRANSFORMS = setOf(
            Transforms.TRANSFORM_ENVELOPED_SIGNATURE,
            Transforms.TRANSFORM_C14N_OMIT_COMMENTS,
            Transforms.TRANSFORM_C14N_WITH_COMMENTS,
            Transforms.TRANSFORM_C14N11_OMIT_COMMENTS,
            Transforms.TRANSFORM_C14N11_WITH_COMMENTS,
            Transforms.TRANSFORM_C14N_EXCL_OMIT_COMMENTS,
            Transforms.TRANSFORM_C14N_EXCL_WITH_COMMENTS,
        )
    }
}
