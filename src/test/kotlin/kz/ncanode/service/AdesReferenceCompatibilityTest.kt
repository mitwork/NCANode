package kz.ncanode.service

import io.kotest.core.annotation.Condition
import io.kotest.core.annotation.EnabledIf
import io.kotest.core.spec.Spec
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kz.ncanode.TestResources
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.ades.AdesSubIndication
import kz.ncanode.dto.ades.AdesValidationStatus
import kz.ncanode.dto.certificate.CertificateRevocation
import kz.ncanode.dto.request.CadesVerifyRequest
import kz.ncanode.dto.request.PadesSignRequest
import kz.ncanode.dto.request.PadesVerifyRequest
import kz.ncanode.dto.request.SignerRequest
import kz.ncanode.dto.request.XadesSignRequest
import kz.ncanode.dto.request.XadesVerifyRequest
import kz.ncanode.wrapper.DocumentWrapper
import kz.ncanode.wrapper.XMLSignatureWrapper
import org.w3c.dom.Element
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import kotlin.reflect.KClass

/**
 * Спека целиком включается только когда эталонные файлы лежат на месте **и**
 * доступна боевая инфраструктура НУЦ.
 *
 * Именно спека, а не отдельные тесты: без этого Spring поднимал бы контекст
 * с боевыми адресами, а `CaService` по `@Scheduled(initialDelay = 0)` тянул бы
 * боевой CA-бандл на каждом прогоне CI — ради тестов, которые всё равно
 * пропущены.
 *
 * Про доступность: эталоны подписаны боевыми ключами, поэтому их проверка
 * опирается на боевые CA и OCSP. Адреса НУЦ отвечают не всегда — наблюдалась
 * тишина дольше любого разумного таймаута. Молчащий сервер — это среда, а не
 * расхождение форматов, и красить им прогон нельзя: иначе первым делом станет
 * непонятно, сломали мы совместимость или просто нет сети.
 */
class ReferenceSignaturesPresent : Condition {
    override fun evaluate(kclass: KClass<out Spec>): Boolean =
        javaClass.classLoader.getResource("ades/cades") != null &&
            SAMPLES.any { javaClass.classLoader.getResource("ades/$it") != null } &&
            productionPkiReachable()

    private fun productionPkiReachable(): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("pki.gov.kz", 80), REACHABILITY_TIMEOUT_MS)
            true
        }
    } catch (e: IOException) {
        LoggerFactory.getLogger(ReferenceSignaturesPresent::class.java)
            .warn("Skipping the reference signatures: production PKI is unreachable ({})", e.message)
        false
    }

    private companion object {
        val SAMPLES = listOf("cades/b.cms", "xades/b.xml", "pades/b.pdf")
        const val REACHABILITY_TIMEOUT_MS = 3000
    }
}

/**
 * Проверка **эталонных подписей NCALayer** — вторая половина совместимости.
 *
 * Остальные AdES-спеки проверяют наши же подписи roundtrip'ом: они доказывают,
 * что мы читаем собственный формат, но не что мы читаем чужой. Здесь входные
 * данные созданы реализацией НУЦ.
 *
 * Файлов в репозитории нет и, скорее всего, не будет: NCALayer выпускает
 * уровни выше T только боевыми ключами, а боевая подпись — это реальные ИИН и
 * ФИО, которым в публичном репозитории не место. Поэтому каждый тест
 * **пропускается**, если своего файла не нашёл: спека рассчитана на локальный
 * прогон у того, у кого эти подписи есть.
 *
 * Как положить файлы — `src/test/resources/ades/README.md`. Профиль
 * `reference` переключает адреса на боевую иерархию: тестовым бандлом боевую
 * подпись проверить нельзя, цепочка не соберётся.
 */
@SpringBootTest
@ActiveProfiles("test", "reference")
@EnabledIf(ReferenceSignaturesPresent::class)
class AdesReferenceCompatibilityTest(
    @param:Autowired private val cadesService: CadesService,
    @param:Autowired private val xadesService: XadesService,
    @param:Autowired private val padesService: PadesService,
    @param:Autowired private val caService: CaService,
) : FunSpec({

    beforeSpec {
        // Синхронно, иначе первый OCSP-запрос уйдёт раньше загрузки бандла
        // и издатель окажется null (quirk #18).
        caService.updateCache(true)
    }

    /** Содержимое эталонного файла в Base64 либо `null`, если файла нет. */
    fun reference(path: String): String? =
        AdesReferenceCompatibilityTest::class.java.classLoader
            .getResourceAsStream("ades/$path")?.use { Base64.getEncoder().encodeToString(it.readBytes()) }

    val fullCheck = setOf(CertificateRevocation.OCSP, CertificateRevocation.CRL)

    // ---- CAdES ----

    listOf(
        "b.cms" to AdesLevel.B,
        "t.cms" to AdesLevel.T,
        "lt.cms" to AdesLevel.LT,
        "lta.cms" to AdesLevel.LTA,
    ).forEach { (file, expected) ->
        val signature = reference("cades/$file")
        test("CAdES $expected from NCALayer verifies").config(enabled = signature != null) {
            val result = cadesService.verify(
                CadesVerifyRequest().apply {
                    cms = signature!!
                    revocationCheck = fullCheck
                },
            )

            result.valid shouldBe true
            result.level shouldBe expected
            result.verifiedLevel shouldBe expected
        }
    }

    val detached = reference("cades/detached-b.cms")
    val detachedData = reference("cades/detached-data.txt")
    test("detached CAdES from NCALayer verifies against its data")
        .config(enabled = detached != null && detachedData != null) {
            val result = cadesService.verify(
                CadesVerifyRequest().apply {
                    cms = detached!!
                    data = detachedData
                    revocationCheck = fullCheck
                },
            )

            result.valid shouldBe true
        }

    // ---- XAdES ----

    listOf(
        "b.xml" to AdesLevel.B,
        "t.xml" to AdesLevel.T,
        "lt.xml" to AdesLevel.LT,
        "lta.xml" to AdesLevel.LTA,
    ).forEach { (file, expected) ->
        val signature = reference("xades/$file")
        test("XAdES $expected from NCALayer verifies").config(enabled = signature != null) {
            val result = xadesService.verify(
                XadesVerifyRequest().apply {
                    xml = String(Base64.getDecoder().decode(signature!!))
                    revocationCheck = fullCheck
                },
            )

            result.valid shouldBe true
            result.level shouldBe expected
            result.verifiedLevel shouldBe expected
        }
    }

    // ---- PAdES ----

    listOf(
        "b.pdf" to AdesLevel.B,
        "t.pdf" to AdesLevel.T,
        "lt.pdf" to AdesLevel.LT,
        "lta.pdf" to AdesLevel.LTA,
        "visible-b.pdf" to AdesLevel.B,
        "visible-lta.pdf" to AdesLevel.LTA,
    ).forEach { (file, expected) ->
        val signature = reference("pades/$file")
        test("PAdES $file from NCALayer verifies").config(enabled = signature != null) {
            val result = padesService.verify(
                PadesVerifyRequest().apply {
                    pdf = signature!!
                    revocationCheck = fullCheck
                },
            )

            result.valid shouldBe true
            result.level shouldBe expected
            result.verifiedLevel shouldBe expected
        }
    }

    // ---- Веб-API NCALayer (декабрь 2026): подписи, запрошенные сайтом ----
    //
    // Выпущены через веб-сокет (`kz.gov.pki.knca.basics`, `format: cades |
    // xades | pades`) страницей `scripts/ncalayer-ades.html`. Отдельные файлы,
    // а не замена прежних: путь через веб-API у NCALayer свой, и параметры
    // там другие — `multiSignable` у XAdES, штамп у PAdES.

    fun testSigner() = SignerRequest().apply {
        key = TestResources.loadAsBase64("p12/individual_valid.p12")
        password = TestResources.P12_PASSWORD
    }

    fun xmlSignatures(xml: String): List<Element> {
        val nodes = DocumentWrapper(xml).document
            .getElementsByTagNameNS("http://www.w3.org/2000/09/xmldsig#", "Signature")
        return (0 until nodes.length).map { nodes.item(it) as Element }
    }

    val webCades = reference("cades/web-t.cms")
    test("CAdES T requested by a web page through NCALayer verifies").config(enabled = webCades != null) {
        val result = cadesService.verify(
            CadesVerifyRequest().apply {
                cms = webCades!!
                revocationCheck = fullCheck
            },
        )

        result.valid shouldBe true
        result.level shouldBe AdesLevel.T
        result.verifiedLevel shouldBe AdesLevel.T
    }

    val webXades = reference("xades/web-t-multi.xml")?.let { String(Base64.getDecoder().decode(it)) }
    test("XAdES T with multiSignable from NCALayer verifies").config(enabled = webXades != null) {
        // До поддержки XPath Filter 2.0 эта подпись отвергалась проверкой
        // покрытия: трансформ был вне белого списка.
        val result = xadesService.verify(
            XadesVerifyRequest().apply {
                xml = webXades!!
                revocationCheck = fullCheck
            },
        )

        result.valid shouldBe true
        result.level shouldBe AdesLevel.T
        result.verifiedLevel shouldBe AdesLevel.T

        val signature = XMLSignatureWrapper(xmlSignatures(webXades!!).single())
        signature.coversWholeDocument() shouldBe true
        signature.excludesAllSignatures() shouldBe true
    }

    test("our co-signature keeps an NCALayer multiSignable XAdES intact").config(enabled = webXades != null) {
        // Доподписываем тестовым ключом без явного режима: он должен
        // унаследоваться от подписи NCALayer. Полную проверку здесь не
        // гоняем — под профилем reference тестовый ключ не доверен; важно,
        // что подпись NCALayer проверяется «в лоб», без снятия нашей.
        val cosigned = xadesService.sign(
            XadesSignRequest().apply {
                xml = webXades!!
                signers = listOf(testSigner())
                level = AdesLevel.B
            },
        ).xml.shouldNotBeNull()

        val signatures = xmlSignatures(cosigned).map { XMLSignatureWrapper(it) }
        signatures.size shouldBe 2
        signatures.forEach { signature ->
            signature.check() shouldBe true
            signature.coversWholeDocument() shouldBe true
            signature.excludesAllSignatures() shouldBe true
        }
    }

    // Обратное направление: первую подпись поставил NCANode (тестовым ключом,
    // multiSignable), вторую — NCALayer через веб-API. То, что файл вообще
    // существует, уже результат: NCALayer отказывается доподписывать документ,
    // если хотя бы одна подпись в нём не multiSignable.
    val ncanodeFirst = reference("xades/web-cosign-over-ncanode.xml")?.let { String(Base64.getDecoder().decode(it)) }
    test("NCALayer co-signs our multiSignable XAdES and both signatures hold")
        .config(enabled = ncanodeFirst != null) {
            val signatures = xmlSignatures(ncanodeFirst!!).map { XMLSignatureWrapper(it) }
            signatures.size shouldBe 2
            // Каждая подпись проверяется «в лоб», без снятия более поздней, —
            // так же, как это делает валидатор НУЦ.
            signatures.forEach { signature ->
                signature.check() shouldBe true
                signature.coversWholeDocument() shouldBe true
                signature.excludesAllSignatures() shouldBe true
            }

            val result = xadesService.verify(
                XadesVerifyRequest().apply {
                    xml = ncanodeFirst
                    revocationCheck = fullCheck
                },
            )
            result.signatures.size shouldBe 2
            // Подпись NCALayer (боевой ключ) проверена полностью.
            val ncalayer = result.signatures[1]
            ncalayer.validationStatus shouldBe AdesValidationStatus.VALID
            ncalayer.verifiedLevel shouldBe AdesLevel.T
            // Наша сделана тестовым ключом: под профилем reference его корень
            // не доверен. Это «не удалось проверить», а не «подпись плохая» —
            // раньше здесь выдавался SIG_CRYPTO_FAILURE.
            val ours = result.signatures[0]
            ours.validationStatus shouldBe AdesValidationStatus.INDETERMINATE
            ours.subIndication shouldNotBe AdesSubIndication.SIG_CRYPTO_FAILURE
        }

    val webPades = reference("pades/web-t-stamp.pdf")
    test("PAdES T with the stamp NCALayer draws itself verifies").config(enabled = webPades != null) {
        val result = padesService.verify(
            PadesVerifyRequest().apply {
                pdf = webPades!!
                revocationCheck = fullCheck
            },
        )

        result.valid shouldBe true
        result.level shouldBe AdesLevel.T
        result.verifiedLevel shouldBe AdesLevel.T
        result.signatures.single().signer.shouldNotBeNull().coversWholeDocument shouldBe true
    }

    test("our co-signature over a PDF stamped by NCALayer keeps the earlier signature valid")
        .config(enabled = webPades != null) {
            val cosigned = padesService.sign(
                PadesSignRequest().apply {
                    pdf = webPades!!
                    signers = listOf(PadesSignRequest.PadesSigner().apply { signer = testSigner() })
                    level = AdesLevel.B
                },
            ).pdf.shouldNotBeNull()

            val result = padesService.verify(PadesVerifyRequest().apply { pdf = cosigned })
            result.signatures.size shouldBe 2
            // Подпись NCALayer цела и после нашей ревизии; документ покрыт
            // последней подписью целиком.
            result.signatures.first().signer.shouldNotBeNull().isValid shouldBe true
            result.signatures.last().signer.shouldNotBeNull().coversWholeDocument shouldBe true
        }

    // Обратное направление для PDF: первую подпись поставил NCANode (тестовый
    // ключ, PAdES-T), вторую со штампом — NCALayer через веб-API. На уже
    // подписанном документе NCALayer новую страницу не добавляет даже при
    // placement=newPage — штамп ложится в левый нижний угол последней страницы
    // (VisibleSignaturePlacement.newPage проверяет getSignatureDictionaries).
    val ncanodeFirstPdf = reference("pades/web-cosign-over-ncanode.pdf")
    test("NCALayer stamps and co-signs our PAdES and both signatures hold")
        .config(enabled = ncanodeFirstPdf != null) {
            val result = padesService.verify(
                PadesVerifyRequest().apply {
                    pdf = ncanodeFirstPdf!!
                    revocationCheck = fullCheck
                },
            )

            result.signatures.size shouldBe 2
            // Ревизия NCALayer со штампом — законная: она подписана, хвоста
            // после неё нет.
            result.subIndication shouldNotBe AdesSubIndication.DOCUMENT_MODIFIED

            val ncalayer = result.signatures[1]
            ncalayer.validationStatus shouldBe AdesValidationStatus.VALID
            ncalayer.verifiedLevel shouldBe AdesLevel.T
            ncalayer.signer.shouldNotBeNull().coversWholeDocument shouldBe true

            // Наша подпись цела, но её тестовый корень под профилем reference
            // не доверен: «не удалось проверить», а не «подпись плохая».
            val ours = result.signatures[0]
            ours.validationStatus shouldBe AdesValidationStatus.INDETERMINATE
            ours.subIndication shouldNotBe AdesSubIndication.SIG_CRYPTO_FAILURE
        }
})
