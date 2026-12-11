package kz.ncanode.wrapper

import kz.ncanode.exception.ClientException
import kz.ncanode.exception.ServerException
import org.apache.xml.security.encryption.XMLCipherParameters
import org.apache.xml.security.exceptions.XMLSecurityException
import org.apache.xml.security.transforms.Transforms
import org.slf4j.LoggerFactory
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.SAXException
import java.io.IOException
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException
import javax.xml.transform.TransformerException
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult

class DocumentWrapper(val document: Document) {

    constructor(xmlStr: String) : this(parse(xmlStr))

    val documentElement: Element
        get() = document.documentElement

    /**
     * Создает и добавляет XMLDSIG подпись.
     */
    fun createXmlSignature(certificateWrapper: CertificateWrapper, referenceUri: String?): XMLSignatureWrapper {
        val uri = resolveReferenceUri(referenceUri)
        val sig = XMLSignatureWrapper(document, certificateWrapper.signAlgorithmId)
        document.documentElement.appendChild(sig.xmlSignature.element)
        val transforms = Transforms(document)

        try {
            transforms.addTransform(Transforms.TRANSFORM_ENVELOPED_SIGNATURE)
            transforms.addTransform(XMLCipherParameters.N14C_XML_CMMNTS)
            sig.xmlSignature.addDocument(uri, transforms, certificateWrapper.hashAlgorithmId)
            sig.xmlSignature.addKeyInfo(certificateWrapper.x509Certificate)
        } catch (e: XMLSecurityException) {
            log.error("XMLDSig Signature creation error", e)
            throw ServerException("XMLDSig Signature creation error", e)
        }

        return sig
    }

    /**
     * Проверяет `referenceUri` подписанта и готовит документ к нему.
     *
     * Допустимы две формы: пусто — подписывается весь документ, и `#id` —
     * элемент, у которого атрибут `Id`, `id` или `ID` равен `id`. Раньше
     * `referenceUri` уходил в xmlsec как есть, и это было сломано с обеих
     * сторон:
     *  - `#id` всегда давал 500 («Cannot resolve element with ID»): без схемы
     *    парсер не знает, что `Id` — это ID-атрибут, пока его так не пометить;
     *  - любой другой URI xmlsec разрешал сам — ходил по `http://` (в том числе
     *    на внутренние адреса, SSRF) и читал `file://` с диска сервера.
     *
     * ⚠️ `/xml/verify` принимает только подпись, покрывающую весь документ:
     * `#id` корневого элемента подходит, `#id` вложенного — нет (частичное
     * покрытие, см. [XMLSignatureWrapper.coversWholeDocument]).
     */
    private fun resolveReferenceUri(referenceUri: String?): String {
        if (referenceUri.isNullOrEmpty()) return ""

        val id = referenceUri.removePrefix("#")
        if (id == referenceUri || id.isEmpty() || id.startsWith("xpointer(")) {
            throw ClientException(
                "referenceUri must be empty (the whole document) or #id of an element in it, got: $referenceUri",
            )
        }

        val matches = idAttributesWithValue(id)
        when {
            matches.isEmpty() -> throw ClientException("referenceUri $referenceUri: no element has this Id")
            matches.size > 1 -> throw ClientException("referenceUri $referenceUri: several elements have this Id")
        }
        val (element, attribute) = matches.single()
        element.setIdAttribute(attribute, true)
        return referenceUri
    }

    /** Элементы документа, у которых `Id`, `id` или `ID` равен [id], с именем атрибута. */
    private fun idAttributesWithValue(id: String): List<Pair<Element, String>> {
        val nodes = document.getElementsByTagName("*")
        return (0 until nodes.length).flatMap { index ->
            val element = nodes.item(index) as Element
            ID_ATTRIBUTES.filter { element.getAttribute(it) == id }.map { element to it }
        }
    }

    override fun toString(): String = try {
        StringWriter().use { stringWriter ->
            val tf = TransformerFactory.newInstance()
            // Hardening: блокирует доступ к внешним сущностям/DTD при
            // сериализации, даже если бы они проникли в DOM.
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
            val transformer = tf.newTransformer()
            transformer.transform(DOMSource(document), StreamResult(stringWriter))
            stringWriter.toString()
        }
    } catch (e: IOException) {
        log.error("XML generation error", e)
        throw ServerException("XML generation error", e)
    } catch (e: TransformerException) {
        log.error("XML generation error", e)
        throw ServerException("XML generation error", e)
    }

    companion object {
        private val log = LoggerFactory.getLogger(DocumentWrapper::class.java)

        /** Имена атрибутов, которые принимаются за идентификатор элемента в `#id`. */
        internal val ID_ATTRIBUTES = listOf("Id", "id", "ID")

        private fun parse(xmlStr: String): Document {
            try {
                val factory = DocumentBuilderFactory.newInstance().apply {
                    isNamespaceAware = true
                    isXIncludeAware = false
                    isExpandEntityReferences = false
                    setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
                }

                // OWASP рекомендует "disallow-doctype-decl=true" как первичную
                // защиту от XXE, но это ломает легитимный XMLDSIG-кейс с
                // внутренним DTD для объявления ID-атрибутов
                // (<!ATTLIST x id ID>). Поэтому DOCTYPE разрешаем, но
                // обезвреживаем все векторы: external entities, external
                // parameter entities, external DTD — запрещены ниже. Плюс
                // FEATURE_SECURE_PROCESSING (выше) ограничивает
                // entity-expansion (billion-laughs).
                val featuresToDisable = listOf(
                    "http://xml.org/sax/features/external-general-entities",
                    "http://xml.org/sax/features/external-parameter-entities",
                    "http://apache.org/xml/features/nonvalidating/load-external-dtd",
                )
                for (feature in featuresToDisable) {
                    try {
                        factory.setFeature(feature, false)
                    } catch (e: ParserConfigurationException) {
                        log.error("ParserConfigurationException was thrown. The feature $feature is probably not supported by your XML processor.")
                    }
                }

                val builder = factory.newDocumentBuilder()
                xmlStr.trim().byteInputStream(StandardCharsets.UTF_8).use { stream ->
                    return builder.parse(stream) ?: throw ServerException("Cannot read XML")
                }
            } catch (e: ParserConfigurationException) {
                log.error("XML parsing error", e)
                throw ServerException("Cannot read XML", e)
            } catch (e: IOException) {
                log.error("XML parsing error", e)
                throw ServerException("Cannot read XML", e)
            } catch (e: SAXException) {
                // Неразборчивый XML пришёл от клиента — это 400, а не наш сбой.
                // Раньше отдавался 500 с ERROR и стек-трейсом в логе на каждый
                // такой запрос.
                log.debug("XML parsing error: {}", e.message)
                throw ClientException("Cannot parse XML: ${e.message}", e)
            }
        }
    }
}
