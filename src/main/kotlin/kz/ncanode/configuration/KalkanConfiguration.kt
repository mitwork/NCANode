package kz.ncanode.configuration

import kz.gov.pki.kalkan.jce.provider.KalkanProvider
import kz.gov.pki.kalkan.xmldsig.KncaXS
import org.apache.xml.security.exceptions.AlgorithmAlreadyRegisteredException
import org.apache.xml.security.transforms.Transform
import org.apache.xml.security.transforms.Transforms
import org.apache.xml.security.transforms.implementations.TransformXPath2Filter
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.security.Security

@Configuration
class KalkanConfiguration {

    @Bean
    fun kalkanProvider(): KalkanProvider {
        log.info("KalkanCrypt version: {}", KalkanProvider::class.java.`package`.implementationVersion)
        val provider = KalkanProvider()
        Security.addProvider(provider)
        loadXmlSecurity()
        return provider
    }

    companion object {
        private val log = LoggerFactory.getLogger(KalkanConfiguration::class.java)

        /**
         * Инициализация XML Security так, как её делает Kalkan, плюс поправка.
         *
         * Конфигурация `kalkancrypt-xmldsig` (`pkigovkz.xml`) регистрирует
         * XPath Filter 2.0 под URI черновика `http://www.w3.org/2002/04/xmldsig-filter2`,
         * а в рекомендации W3C и в подписях — `http://www.w3.org/2002/06/xmldsig-filter2`.
         * Без поправки подпись с таким трансформом не создать и не проверить:
         * «No handler installed for URI». А именно им NCALayer реализует режим
         * `multiSignable` у XAdES. Сам NCALayer регистрирует обработчик так же,
         * вручную.
         *
         * Идемпотентно: повторный вызов ничего не меняет.
         */
        fun loadXmlSecurity() {
            KncaXS.loadXMLSecurity()
            try {
                Transform.register(Transforms.TRANSFORM_XPATH2FILTER, TransformXPath2Filter::class.java)
            } catch (e: AlgorithmAlreadyRegisteredException) {
                log.debug("XPath Filter 2.0 transform is already registered")
            }
        }
    }
}
