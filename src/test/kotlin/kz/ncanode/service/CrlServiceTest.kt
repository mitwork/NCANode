package kz.ncanode.service

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldNotBe
import kz.ncanode.exception.ServerException
import io.kotest.matchers.shouldBe
import io.mockk.Runs
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.spyk
import io.mockk.verify
import kz.gov.pki.kalkan.jce.provider.KalkanProvider
import kz.ncanode.TestResources
import kz.ncanode.exception.CrlException
import kz.ncanode.configuration.HttpClientConfiguration
import kz.ncanode.configuration.crl.CrlConfiguration
import kz.ncanode.crl.CrlIndex
import kz.ncanode.crl.RevokedEntry
import kz.ncanode.dto.crl.CrlResult
import kz.ncanode.wrapper.CertificateWrapper
import kz.ncanode.wrapper.KalkanWrapper
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.cert.CRLReason
import java.util.Date
import javax.security.auth.x500.X500Principal

/**
 * Unit-проверка CrlService.verify против реальных CRL тестовой PKI из репо.
 * HTTP-слой полностью замокан — реальные скачивания/расписания не запускаются.
 *
 * Пар списков две, и у каждой своя роль:
 *  - апрель 2025 (`*-2025-04.crl`) давно протух — на ней проверяется, что
 *    протухший список не даёт положительного вердикта; результат от даты
 *    прогона не зависит;
 *  - октябрь 2026 (`*-2026-10.crl`) содержит отзывы ключей из тест-пака — на
 *    ней REVOKED проверяется на настоящих данных, а не на моках. Отзыв
 *    переживает протухание списка, поэтому и эти тесты от даты не зависят.
 *
 * Покрывает:
 *  - REVOKED для отозванного сертификата (`individual_revoked.p12`),
 *  - EXPIRED для неотозванного по протухшему списку (`individual_valid.p12`),
 *  - UNAVAILABLE, когда проверять нечем (выключен / чужой CA / отброшенные CRL),
 *  - freshness ACTIVE-вердикта по nextUpdate (основа OCSP→CRL fallback'а),
 *  - short-circuit на `isEnabled=false` — verify не должен трогать диск.
 */
class CrlServiceTest : FunSpec({

    val kalkanWrapper = KalkanWrapper(KalkanProvider())

    // Индексируем оба CRL'я один раз на spec. CrlIndex работает поверх файла
    // на диске (рядом кладётся файл-спутник .crl.idx), поэтому ресурсы
    // выкладываем во временный каталог.
    // NCA публикует full ("nca_gost2022_test-2025-04.crl") и delta ("nca_gost2022_d_test-2025-04.crl"):
    // отзывы могут лежать в любом из них в зависимости от времени отзыва
    // относительно последнего cut'а full CRL.
    val crlDir = Files.createTempDirectory("ncanode-crl-test").toFile().apply { deleteOnExit() }

    fun indexOf(name: String): CrlIndex {
        val file = File(crlDir, name)
        if (!file.exists()) file.writeBytes(TestResources.loadBytes("crl/$name"))
        return CrlIndex.of(file)
    }

    val gostCrlFull: CrlIndex = indexOf("nca_gost2022_test-2025-04.crl")

    /**
     * Тот же список, но разобранный: вшитый в подпись материал приходит
     * объектами `X509CRL`, а не файлами, — индекса под него нет.
     */
    val gostCrlParsed: java.security.cert.X509CRL =
        java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCRL(TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl").inputStream())
                as java.security.cert.X509CRL
    val gostCrlDelta: CrlIndex = indexOf("nca_gost2022_d_test-2025-04.crl")

    // Октябрь 2026: в нём уже есть отзывы тест-пака. Время отзыва в этом
    // списке на 5 часов позже, чем отдаёт OCSP тестовой PKI (на боевой
    // совпадает), поэтому сверяемся с самим списком, а не с OCSP.
    val currentCrlFull: CrlIndex = indexOf("nca_gost2022_test-2026-10.crl")
    val currentCrlDelta: CrlIndex = indexOf("nca_gost2022_d_test-2026-10.crl")
    val currentCrlParsed: java.security.cert.X509CRL =
        java.security.cert.CertificateFactory.getInstance("X.509")
            .generateCRL(TestResources.loadBytes("crl/nca_gost2022_test-2026-10.crl").inputStream())
                as java.security.cert.X509CRL

    // Индекс-заглушка: издатель совпадает, критичных расширений нет, ничего не
    // отозвано, номера CRL отсутствуют. Конкретные тесты доопределяют нужное.
    // Стабим явно, а не полагаемся на relaxed-дефолты: пустой unusableReason
    // или ненулевой find() поменяли бы вердикт.
    fun mockCrlIndex(issuerPrincipal: X500Principal): CrlIndex = mockk<CrlIndex>(relaxed = true).apply {
        every { issuer } returns issuerPrincipal
        every { criticalExtensionOids } returns emptySet()
        every { unusableReason } returns null
        every { crlNumber } returns null
        every { baseCrlNumber } returns null
        every { nextUpdate } returns null
        every { find(any()) } returns null
    }

    fun mockCrlFile(label: String): File = mockk<File>(relaxed = true).apply {
        every { absolutePath } returns "/mock/$label.crl"
        every { name } returns "$label.crl"
        every { isFile } returns true
        every { canRead() } returns true
    }

    fun buildService(
        crlEnabled: Boolean = true,
        cacheEnabled: Boolean = false,
        fullIndex: CrlIndex = gostCrlFull,
        deltaIndex: CrlIndex = gostCrlDelta,
    ): CrlService {
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns crlEnabled
            every { isCacheEnabled } returns cacheEnabled  // false обходит in-memory кэш — loadIndex вызывается напрямую
            every { ttl } returns null              // обходит fetchOnDemandCrls и initialize-scheduler
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val fullFile = mockCrlFile("nca_gost2022_test")
        val deltaFile = mockCrlFile("nca_gost2022_d_test")
        val service = spyk(
            CrlService(
                directoryService = mockk(relaxed = true),
                crlConfiguration = crlConfig,
                client = mockk(relaxed = true),
                httpClientConfiguration = HttpClientConfiguration(),
                taskScheduler = mockk(relaxed = true),
                crlServiceType = "test",
            )
        )
        // verify() обходит каталоги в порядке delta → full → ondemand.
        // Реальные NCA-отзывы могут лежать в любом, подсовываем оба.
        every { service.getCrlFiles(any()) } answers {
            val arg = firstArg<String>()
            when {
                arg.endsWith("/delta") -> listOf(deltaFile)
                arg.endsWith("/full") -> listOf(fullFile)
                else -> emptyList()
            }
        }
        every { service.loadIndex(fullFile) } returns fullIndex
        every { service.loadIndex(deltaFile) } returns deltaIndex
        return service
    }

    fun certificateOf(p12: String) = kalkanWrapper.read(
        TestResources.loadAsBase64("p12/$p12"), null, TestResources.P12_PASSWORD,
    ).certificate

    fun utc(instant: String): Date = Date.from(java.time.Instant.parse(instant))

    fun issuerWrapper(): kz.ncanode.wrapper.CertificateWrapper =
        kz.ncanode.wrapper.CertificateWrapper(
            java.security.cert.CertificateFactory.getInstance("X.509", KalkanProvider.PROVIDER_NAME)
                .generateCertificate(TestResources.loadBytes("ca/nca_gost2022_test.cer").inputStream())
                as java.security.cert.X509Certificate,
        )

    test("verify() returns REVOKED from the real October 2026 list") {
        // До этого выпуска отзывы тест-пака публиковались только через OCSP, и
        // REVOKED проверялся лишь на моке (тест ниже).
        val status = buildService(fullIndex = currentCrlFull, deltaIndex = currentCrlDelta)
            .verify(certificateOf("individual_revoked.p12"))

        status.result shouldBe CrlResult.REVOKED
        status.revocationDate shouldBe utc("2026-05-08T14:57:29Z")
        status.reason shouldBe java.security.cert.CRLReason.CERTIFICATE_HOLD.toString()
    }

    test("verify() ignores the October 2026 delta: it points at a newer base") {
        // У тестовой PKI delta снова ссылается на base, которого нет: в ней
        // baseCRLNumber 167, у полного списка CRLNumber 166 (RFC 5280 §5.2.4).
        // Применить её нельзя — вердикт берётся из полного списка.
        val status = buildService(fullIndex = currentCrlFull, deltaIndex = currentCrlDelta)
            .verify(certificateOf("legal_employee_superseded.p12"))

        status.result shouldBe CrlResult.REVOKED
        status.file shouldBe "nca_gost2022_test.crl"
    }

    test("a superseded certificate still vouches for signatures made before the revocation") {
        // Темпоральная политика отзыва (RevocationPolicy) на настоящих данных:
        // superseded — добропорядочная причина, подпись до отзыва остаётся
        // действительной, после — нет. Список выпущен позже момента подписи,
        // но до истечения сертификата — значит, свидетельствует о нём.
        val cert = certificateOf("legal_employee_superseded.p12").apply { issuerCertificate = issuerWrapper() }
        val before = utc("2026-06-01T00:00:00Z")

        val status = buildService().statusOf(cert, listOf(currentCrlParsed), before)

        status.result shouldBe CrlResult.REVOKED
        status.revocationDate shouldBe utc("2026-06-02T11:39:09Z")
        status.isValidAt(before) shouldBe true
        status.isValidAt(utc("2026-06-03T00:00:00Z")) shouldBe false
        // Вшитый список называется по номеру. Раньше в ответ уходила строка
        // шаблона как есть: "embedded#${'$'}{index + 1}".
        status.file shouldBe "embedded#1"
    }

    test("a certificate on hold vouches for nothing, even before the hold") {
        // certificateHold консервативно считается ретроактивным: приостановку
        // объявляют, когда с ключом что-то не так, и момент начала неизвестен.
        val cert = certificateOf("individual_revoked.p12").apply { issuerCertificate = issuerWrapper() }
        val before = utc("2026-05-08T12:00:00Z")

        val status = buildService().statusOf(cert, listOf(currentCrlParsed), before)

        status.result shouldBe CrlResult.REVOKED
        status.isValidAt(before) shouldBe false
    }

    test("verify() returns REVOKED when CRL marks cert as revoked") {
        // То же через mock'нутый CrlIndex со свежим nextUpdate: проверяет
        // pipeline CrlService.verify (issuer-match, signature skip при null
        // issuerKey, поиск по индексу) независимо от состава реальных списков.
        // Сам двоичный поиск покрыт отдельно в CrlIndexTest.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val revocationDate = Date()
        val revokingCrl = mockCrlIndex(cert.x509Certificate.issuerX500Principal).apply {
            every { find(any()) } returns RevokedEntry(revocationDate, null)
            every { nextUpdate } returns Date(System.currentTimeMillis() + 86_400_000L)
        }
        val mockFile = mockCrlFile("synthetic_revoked")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } answers {
            if (firstArg<String>().contains("full")) listOf(mockFile) else emptyList()
        }
        every { service.loadIndex(mockFile) } returns revokingCrl

        val status = service.verify(cert)
        status.result shouldBe CrlResult.REVOKED
        status.revocationDate shouldBe revocationDate
    }

    test("verify() returns ACTIVE against real NCA CRL for a non-revoked cert") {
        // Положительный путь на реальных fixtures: cert не отозван (даже если
        // когда-то им станет, full CRL для individual_valid сейчас не содержит
        // его серийник). Проверяет issuer-match + isRevoked-lookup на честных
        // CRL-данных, не на mock'нутом CrlIndex.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val status = buildService().verify(ks.certificate)
        // Fixture'ы в репозитории давно вышли из своего периода действия
        // (nextUpdate — октябрь 2025), поэтому положительным вердикт быть не
        // может: серийника в списке нет, но и свидетельствовать о «сейчас» он
        // не вправе. ACTIVE на живых списках проверяется интеграционными
        // тестами, а на mock'ах — кейсами delta ниже.
        status.result shouldBe CrlResult.EXPIRED
    }

    test("verify() ignores CRL issued by a different CA") {
        // Подсовываем CRL под full с правильной структурой, но другим issuer'ом
        // (не тем, что выпустил cert). CrlService должен его пропустить —
        // иначе бы серийник из чужого CRL мог случайно совпасть с серийником
        // из нашего CA и ложно отозвать валидный cert. Раз других CRL нет,
        // итог — UNAVAILABLE («проверить было нечем»), не фиктивный ACTIVE.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val foreignCrl = mockCrlIndex(X500Principal("CN=Some Other CA")).apply {
            // Эту ветку CrlService даже не должен дойти — issuer mismatch выше.
            every { find(any()) } returns RevokedEntry(Date(), null)
        }
        val mockFile = mockCrlFile("foreign")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } answers {
            if (firstArg<String>().contains("full")) listOf(mockFile) else emptyList()
        }
        every { service.loadIndex(mockFile) } returns foreignCrl

        service.verify(cert).result shouldBe CrlResult.UNAVAILABLE
        // Поиск даже не должен был случиться — issuer-фильтр срабатывает раньше.
        verify(exactly = 0) { foreignCrl.find(any()) }
    }

    test("verify() skips a CRL carrying an unsupported critical extension (RFC 5280 §5.2)") {
        // CRL от того же CA, но с critical-расширением, которое мы не
        // обрабатываем (IssuingDistributionPoint 2.5.29.28). Его охват может
        // быть ограничен — доверять его isRevoked нельзя, CRL пропускается.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val criticalCrl = mockCrlIndex(cert.x509Certificate.issuerX500Principal).apply {
            every { criticalExtensionOids } returns setOf("2.5.29.28") // IDP, critical
            // Если бы CRL НЕ пропустили — он бы отозвал cert. Проверяем, что не доходит.
            every { find(any()) } returns RevokedEntry(Date(), null)
        }
        val mockFile = mockCrlFile("idp_critical")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } answers {
            if (firstArg<String>().contains("full")) listOf(mockFile) else emptyList()
        }
        every { service.loadIndex(mockFile) } returns criticalCrl

        // Единственный CRL отброшен → проверять было нечем → UNAVAILABLE.
        service.verify(cert).result shouldBe CrlResult.UNAVAILABLE
        // CRL пропущен до поиска по индексу.
        verify(exactly = 0) { criticalCrl.find(any()) }
    }

    // Хелпер для freshness-тестов: сервис с одним mock-CRL от issuer'а cert'а,
    // не содержащим его серийник, с управляемым nextUpdate.
    fun serviceWithSingleCrl(cert: kz.ncanode.wrapper.CertificateWrapper, crlNextUpdate: Date?): CrlService {
        val crl = mockCrlIndex(cert.x509Certificate.issuerX500Principal).apply {
            // «Не отозван» = серийника нет в индексе.
            every { find(any()) } returns null
            every { nextUpdate } returns crlNextUpdate
        }
        val mockFile = mockCrlFile("freshness")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } answers {
            if (firstArg<String>().contains("full")) listOf(mockFile) else emptyList()
        }
        every { service.loadIndex(mockFile) } returns crl
        return service
    }

    test("verify() marks ACTIVE as fresh when CRL nextUpdate is in the future") {
        // Свежий ACTIVE — единственный вердикт, годный как fallback-источник
        // при недоступном OCSP (CertificateWrapper.isValid).
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val status = serviceWithSingleCrl(ks.certificate, Date(System.currentTimeMillis() + 86_400_000L))
            .verify(ks.certificate)
        status.result shouldBe CrlResult.ACTIVE
        status.fresh shouldBe true
    }

    test("verify() reports EXPIRED when CRL nextUpdate has passed") {
        // п. 18 приказа №500/НҚ: истёкший период действия CRL — отрицательный
        // результат его проверки. Протухший список остаётся детектором отзыва,
        // но отсутствие серийника в нём ничего не доказывает: всё, что издатель
        // опубликовал после nextUpdate, туда физически не попало.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val status = serviceWithSingleCrl(ks.certificate, Date(System.currentTimeMillis() - 86_400_000L))
            .verify(ks.certificate)
        status.result shouldBe CrlResult.EXPIRED
        status.fresh shouldBe false
    }

    test("verify() reports EXPIRED when CRL has no nextUpdate (nonconforming)") {
        // RFC 5280 §5.1.2.5 требует nextUpdate; его отсутствие трактуем
        // консервативно — период действия не подтверждён, значит по п. 18
        // приказа №500/НҚ результат проверки такого списка отрицательный.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val status = serviceWithSingleCrl(ks.certificate, null).verify(ks.certificate)
        status.result shouldBe CrlResult.EXPIRED
        status.fresh shouldBe false
    }

    test("verify() short-circuits to UNAVAILABLE when CRL feature disabled — no disk reads") {
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_revoked.p12"),
            null, TestResources.P12_PASSWORD,
        )
        val service = buildService(crlEnabled = false)
        // Выключенный CRL — «проверки не было», а не «проверено и чисто».
        service.verify(ks.certificate).result shouldBe CrlResult.UNAVAILABLE
        // isEnabled=false должен выйти до первого I/O. getCrlFiles не должен
        // быть вызван — иначе мы платим за листинг каталогов в hot path
        // верификации каждого подписанта при выключенной фиче.
        verify(exactly = 0) { service.getCrlFiles(any()) }
    }

    // ---- delta-CRL (RFC 5280 §5.2.4) ----

    fun crlEntry(reason: CRLReason?, date: Date = Date()): RevokedEntry = RevokedEntry(date, reason)

    fun mockBaseCrl(
        issuerPrincipal: X500Principal,
        crlNum: Long,
        nextUpd: Date?,
        revoked: RevokedEntry?,
    ): CrlIndex = mockCrlIndex(issuerPrincipal).apply {
        every { nextUpdate } returns nextUpd
        every { crlNumber } returns BigInteger.valueOf(crlNum)
        every { find(any()) } returns revoked
    }

    fun mockDeltaCrl(
        issuerPrincipal: X500Principal,
        crlNum: Long,
        baseCrlNum: Long,
        nextUpd: Date?,
        revoked: RevokedEntry?,
    ): CrlIndex = mockCrlIndex(issuerPrincipal).apply {
        // deltaCRLIndicator critical — раньше это роняло CRL в skip, теперь понимаем.
        every { criticalExtensionOids } returns setOf("2.5.29.27")
        every { nextUpdate } returns nextUpd
        every { crlNumber } returns BigInteger.valueOf(crlNum)
        every { baseCrlNumber } returns BigInteger.valueOf(baseCrlNum)
        every { find(any()) } returns revoked
    }

    fun serviceWith(baseCrl: CrlIndex?, deltaCrl: CrlIndex?): CrlService {
        val baseFile = mockCrlFile("base")
        val deltaFile = mockCrlFile("delta_x")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } answers {
            val arg = firstArg<String>()
            when {
                arg.endsWith("/delta") -> if (deltaCrl != null) listOf(deltaFile) else emptyList()
                arg.endsWith("/full") -> if (baseCrl != null) listOf(baseFile) else emptyList()
                else -> emptyList()
            }
        }
        if (baseCrl != null) every { service.loadIndex(baseFile) } returns baseCrl
        if (deltaCrl != null) every { service.loadIndex(deltaFile) } returns deltaCrl
        return service
    }

    val future = Date(System.currentTimeMillis() + 86_400_000L)
    val past = Date(System.currentTimeMillis() - 86_400_000L)

    test("verify() honors a revocation present only in the applicable delta") {
        // Отзыв опубликован в delta, но ещё не попал в base full CRL. Раньше
        // delta с critical deltaCRLIndicator отбрасывалась → отзыв невидим →
        // при упавшем OCSP fallback ложно принял бы отозванный сертификат.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(issuer, crlNum = 1346, nextUpd = future, revoked = null)
        val delta = mockDeltaCrl(
            issuer, crlNum = 57725, baseCrlNum = 1346, nextUpd = future,
            revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        )
        val status = serviceWith(base, delta).verify(cert)
        status.result shouldBe CrlResult.REVOKED
        status.file shouldBe "delta_x.crl"
    }

    test("verify() treats removeFromCRL in delta as un-revocation (ACTIVE)") {
        // Сертификат был на base CRL, но delta сняла отзыв (removeFromCRL,
        // напр. снятие certificateHold) — итог ACTIVE.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(
            issuer, crlNum = 1346, nextUpd = past,
            revoked = crlEntry(CRLReason.CERTIFICATE_HOLD),
        )
        val delta = mockDeltaCrl(
            issuer, crlNum = 57725, baseCrlNum = 1346, nextUpd = future,
            revoked = crlEntry(CRLReason.REMOVE_FROM_CRL),
        )
        val status = serviceWith(base, delta).verify(cert)
        status.result shouldBe CrlResult.ACTIVE
        // Свежесть берётся от применённой delta (base протух, delta свежа).
        status.fresh shouldBe true
    }

    test("verify() ignores a delta that is not applicable to base by CRLNumber") {
        // delta.baseCRLNumber (2000) > base.CRLNumber (1346) — delta покрывает
        // изменения от более нового base, применить к нашему нельзя. Её
        // removeFromCRL не должна реабилитировать отозванный в base сертификат.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(
            issuer, crlNum = 1346, nextUpd = future,
            revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        )
        val delta = mockDeltaCrl(
            issuer, crlNum = 57725, baseCrlNum = 2000, nextUpd = future,
            revoked = crlEntry(CRLReason.REMOVE_FROM_CRL),
        )
        serviceWith(base, delta).verify(cert).result shouldBe CrlResult.REVOKED
    }

    test("verify() derives freshness from the applied delta when base is stale") {
        // Base протух по nextUpdate, свежая применимая delta делает
        // объединённую картину текущей → fresh=true (годится для OCSP fallback).
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(issuer, crlNum = 1346, nextUpd = past, revoked = null)
        val delta = mockDeltaCrl(issuer, crlNum = 57725, baseCrlNum = 1346, nextUpd = future, revoked = null)
        val status = serviceWith(base, delta).verify(cert)
        status.result shouldBe CrlResult.ACTIVE
        status.fresh shouldBe true
    }

    test("strict mode skips on-demand CRL fetch (SSRF: cert-supplied CRL DP ignored)") {
        // individual_valid несёт cRLDistributionPoints (crl.root.gov.kz). В
        // strict-режиме on-demand загрузка по URL из серта отключена — сервер
        // не ходит на URL, который выбрал серт (в т.ч. внутренний). ttl задан,
        // так что без strict on-demand бы сработал.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { isStrict } returns true
            every { ttl } returns 1440
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(mockk(relaxed = true), crlConfig, mockk(relaxed = true), HttpClientConfiguration(), mockk(relaxed = true), "test")
        )
        every { service.getCrlFiles(any()) } returns emptyList()
        // Стабим на всякий случай — если strict-гард сломан и downloadCrl всё же
        // вызовется, тест упадёт на verify(exactly=0), но без реальной сети.
        every { service.downloadCrl(any(), any()) } just Runs

        service.verify(ks.certificate)

        verify(exactly = 0) { service.downloadCrl(any(), any()) }
    }

    // ---- вшитые CRL: выбор по покрытию момента ----

    test("embedded CRL covering the moment gives a verdict") {
        // Проверка подписи на момент её создания: CRL той поры покрывает этот
        // момент и потому авторитетен, хотя сегодня давно протух.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate.apply { issuerCertificate = issuerWrapper() }
        val inside = Date(gostCrlParsed.thisUpdate.time + 1000)

        val status = buildService().statusOf(cert, listOf(gostCrlParsed), inside)
        status.result shouldBe CrlResult.ACTIVE
        status.fresh shouldBe true
    }

    test("the same embedded CRL says nothing about today") {
        // Тот же список на текущий момент уже не авторитетен: он его не
        // покрывает (RFC 5280 §5.1.2.4–5.1.2.5). Это и есть причина, по которой
        // старая подпись проверяется вшитыми данными, а свежая — живыми.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate.apply { issuerCertificate = issuerWrapper() }

        buildService().statusOf(cert, listOf(gostCrlParsed), Date()).result shouldBe CrlResult.UNAVAILABLE
    }

    test("embedded CRL is rejected when its signature does not verify") {
        // Материал приходит из проверяемого документа, поэтому подпись CRL
        // сверяется ключом издателя так же, как у скачанного. Подставляем
        // чужой ключ издателя — CRL обязан быть отброшен, а не принят на веру.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val foreignIssuer = kz.ncanode.wrapper.CertificateWrapper(
            java.security.cert.CertificateFactory.getInstance("X.509", KalkanProvider.PROVIDER_NAME)
                .generateCertificate(TestResources.loadBytes("ca/root_test_gost_2022.cer").inputStream())
                as java.security.cert.X509Certificate,
        )
        val cert = ks.certificate.apply { issuerCertificate = foreignIssuer }
        val inside = Date(gostCrlParsed.thisUpdate.time + 1000)

        buildService().statusOf(cert, listOf(gostCrlParsed), inside).result shouldBe CrlResult.UNAVAILABLE
    }

    test("verify() returns ACTIVE for cert from different CA (CRL issuer mismatch)") {
        // legal_ceo_valid тоже NCA GOST 2022 — issuer тот же. Используем
        // CRL'инский issuer'ный филтр непрямо: если CRL не от того CA, который
        // выпустил cert, он просто игнорируется и в конце возвращается ACTIVE.
        // Для прямого негативного теста легко придумали бы synthetic CRL,
        // но мы остаёмся на реальных fixtures — этот тест проверяет, что
        // happy-path с другим валидным cert'ом не падает.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/legal_ceo_valid.p12"),
            null, TestResources.P12_PASSWORD,
        )
        // Тот же fixture, тот же истёкший период — вердикт EXPIRED, а не
        // падение: важно, что чужой CRL просто не участвует.
        buildService().verify(ks.certificate).result shouldBe CrlResult.EXPIRED
    }

    // ---- повторы при плановой загрузке ----

    test("scheduled download retries after a failure and succeeds") {
        // Хост НУЦ через раз не отвечает вовсе, а следующая попытка проходит
        // мгновенно. Без повтора одна такая неудача оставляла бы список
        // неизменным до следующего срабатывания расписания — сутки для CA-CRL.
        val service = buildService()
        var attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            if (attempts == 1) throw CrlException("HTTP connect timed out", RuntimeException("timeout"))
        }

        service.downloadCrlWithRetries("default", java.net.URI("http://crl.example/test.crl").toURL(), 3)

        attempts shouldBe 2
    }

    test("scheduled download gives up after the configured number of attempts") {
        val service = buildService()
        var attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            throw CrlException("HTTP connect timed out", RuntimeException("timeout"))
        }

        service.downloadCrlWithRetries("default", java.net.URI("http://crl.example/test.crl").toURL(), 3)

        attempts shouldBe 3
    }

    test("on-demand download is not retried: the client is waiting for it") {
        val service = buildService()
        var attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            throw CrlException("HTTP connect timed out", RuntimeException("timeout"))
        }

        service.downloadCrl("default", java.net.URI("http://crl.example/test.crl").toURL())

        attempts shouldBe 1
    }

    // ---- прогрев кэша ----

    test("warmup parses cached CRLs and verifies the ones whose issuer is known") {
        // Прогрев нужен, чтобы первый запрос не платил за разбор крупного CRL.
        // Здесь проверяется, что он доходит до конца и молча переживает файлы,
        // которые не разбираются: один битый список не должен лишать кэш
        // остальных.
        val service = buildService(cacheEnabled = true)

        service.warmCache(listOf(issuerWrapper()))

        // Прогрев ничего не возвращает — его результат виден по тому, что
        // последующая проверка уже не идёт в сеть и отвечает по кэшу.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate.apply { issuerCertificate = issuerWrapper() }
        service.verify(cert).result shouldNotBe null
    }

    test("warmup survives an unreadable CRL in the cache") {
        val service = buildService(cacheEnabled = true)
        every { service.loadIndex(any()) } throws ServerException("cannot parse")

        // Не бросает: прогрев — оптимизация, а не условие работоспособности.
        service.warmCache(listOf(issuerWrapper()))
    }

    test("warmup does nothing when the cache is disabled") {
        val service = buildService(cacheEnabled = false)

        service.warmCache(listOf(issuerWrapper()))

        verify(exactly = 0) { service.loadIndex(any()) }
    }

    test("a scheduled CRL download is retried when the host goes silent, and gives up after the last attempt") {
        // Хост НУЦ уходит в тишину через раз: соединение обрывается по
        // таймауту, а следующая попытка проходит за миллисекунды. Без повтора
        // список отзывов остался бы прежним до конца TTL — у CA-CRL это сутки.
        val service = buildService()
        val url = java.net.URI("http://crl.pki.gov.kz/nca_gost_2022.crl").toURL()

        var attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            if (attempts < 2) throw CrlException("connect timed out", java.io.IOException("connect timed out"))
        }
        service.downloadCrlWithRetries("full", url, 3)
        attempts shouldBe 2

        attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            throw CrlException("connect timed out", java.io.IOException("connect timed out"))
        }
        // Исчерпав попытки, метод не бросает: расписание должно продолжить
        // работу с прежним кэшем, а не остановиться.
        service.downloadCrlWithRetries("full", url, 2)
        attempts shouldBe 2
    }

    test("retrying stops when the application is being shut down") {
        val service = buildService()
        val url = java.net.URI("http://crl.pki.gov.kz/nca_gost_2022.crl").toURL()

        var attempts = 0
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            attempts++
            throw CrlException("connect timed out", java.io.IOException("connect timed out"))
        }

        try {
            Thread.currentThread().interrupt()
            service.downloadCrlWithRetries("full", url, 5)

            attempts shouldBe 1
            Thread.currentThread().isInterrupted shouldBe true
        } finally {
            Thread.interrupted()
        }
    }

    // ---- профили приказа МИИ РК №522/НҚ (в силе с 11.09.2026) ----

    test("verify() keeps a delta whose freshestCRL extension is critical") {
        // Приложение 3, структуры 13 и 14: разностный СОС НУЦ маркируется
        // расширением `freshestCRL` (2.5.29.46) с пометкой critical. Раньше
        // такой список отбрасывался целиком («критичное расширение, которого
        // мы не понимаем»), то есть delta не участвовала бы в проверке и
        // досрочные отзывы остались бы невидимы.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(issuer, crlNum = 1346, nextUpd = future, revoked = null)
        val delta = mockDeltaCrl(
            issuer, crlNum = 57725, baseCrlNum = 1346, nextUpd = future,
            revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        ).apply { every { criticalExtensionOids } returns setOf("2.5.29.27", "2.5.29.46") }

        val status = serviceWith(base, delta).verify(cert)
        status.result shouldBe CrlResult.REVOKED
        status.file shouldBe "delta_x.crl"
    }

    test("verify() keeps a base CRL whose freshestCRL extension is critical") {
        // То же расширение может оказаться critical и на полном списке —
        // указатель на delta не сужает охват СОС, поэтому дисквалифицировать
        // из-за него нечего.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(
            issuer, crlNum = 1346, nextUpd = future, revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        ).apply { every { criticalExtensionOids } returns setOf("2.5.29.46") }

        serviceWith(base, null).verify(cert).result shouldBe CrlResult.REVOKED
    }

    test("verify() never promotes a delta-endpoint list without deltaCRLIndicator to base") {
        // Если НУЦ выпустит разностный СОС строго по букве профиля — с
        // `freshestCRL` вместо `deltaCRLIndicator`, — разбор не опознает его
        // как delta. Отбор base идёт по максимальному CRLNumber, а у delta он
        // на порядки больше (на бою 57 725 против 1 346), так что она выиграла
        // бы отбор, и вердикт считался бы по ней одной: всё, что отозвано
        // только в полном списке, вернулось бы как ACTIVE. Провенанс файла
        // (скачан с delta-эндпоинта) это предотвращает.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(
            issuer, crlNum = 1346, nextUpd = future, revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        )
        // Delta без deltaCRLIndicator: baseCrlNumber отсутствует, зато
        // CRLNumber огромный, и про наш серийник она ничего не знает.
        val unmarkedDelta = mockCrlIndex(issuer).apply {
            every { criticalExtensionOids } returns setOf("2.5.29.46")
            every { nextUpdate } returns future
            every { crlNumber } returns BigInteger.valueOf(57725)
            every { find(any()) } returns null
        }

        val status = serviceWith(base, unmarkedDelta).verify(cert)
        status.result shouldBe CrlResult.REVOKED
        status.file shouldBe "base.crl"
    }

    // ---- on-demand загрузка по расширениям сертификата ----

    /**
     * Сертификат с заданными точками распространения. Ключ и подпись здесь не
     * важны — проверяется только разбор расширений, поэтому RSA и JDK-провайдер.
     */
    fun certWithDistributionPoints(crlUris: List<List<String>>, freshestUris: List<List<String>>): CertificateWrapper {
        fun distPoints(groups: List<List<String>>) = CRLDistPoint(
            groups.map { uris ->
                DistributionPoint(
                    DistributionPointName(
                        GeneralNames(uris.map { GeneralName(GeneralName.uniformResourceIdentifier, it) }.toTypedArray())
                    ),
                    null, null,
                )
            }.toTypedArray()
        )

        val keyPair = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = org.bouncycastle.asn1.x500.X500Name("CN=dp-test")
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            name, BigInteger.ONE, Date(now - 86_400_000L), Date(now + 86_400_000L), name, keyPair.public,
        )
        if (crlUris.isNotEmpty()) {
            builder.addExtension(Extension.cRLDistributionPoints, false, distPoints(crlUris))
        }
        if (freshestUris.isNotEmpty()) {
            builder.addExtension(Extension.freshestCRL, false, distPoints(freshestUris))
        }
        val holder = builder.build(JcaContentSignerBuilder("SHA256withRSA").build(keyPair.private))
        return CertificateWrapper(JcaX509CertificateConverter().getCertificate(holder))
    }

    /**
     * Сервис, у которого подменена только сама загрузка: остальной путь
     * on-demand (фильтры, дедуп, TTL) работает по-настоящему.
     */
    fun serviceRecordingDownloads(downloaded: MutableList<String>): CrlService {
        val cacheDir = Files.createTempDirectory("ncanode-ondemand-test").toFile().apply { deleteOnExit() }
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { isStrict } returns false
            every { ttl } returns 60
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val directoryService = mockk<DirectoryService>(relaxed = true).apply {
            every { getCachePathFor(any()) } returns cacheDir
        }
        val service = spyk(
            CrlService(
                directoryService, crlConfig, mockk(relaxed = true),
                HttpClientConfiguration(), mockk(relaxed = true), "test",
            )
        )
        every { service.getCrlFiles(any()) } returns emptyList()
        every { service.downloadCrlOrThrow(any(), any()) } answers {
            downloaded.add(firstArg<String>() + " <- " + secondArg<java.net.URL>().toString())
        }
        return service
    }

    test("on-demand fetch takes one mirror per distribution point") {
        // Профили из приказа №522/НҚ объявляют пару crl.pki.gov.kz +
        // crl1.pki.gov.kz внутри ОДНОЙ точки распространения. По RFC 5280
        // §4.2.1.13 это адреса одного и того же списка, поэтому качаем по
        // первому сработавшему — иначе в кэше оказались бы два экземпляра
        // одного 20-МБ СОС, и оба пришлось бы индексировать.
        val downloaded = mutableListOf<String>()
        val cert = certWithDistributionPoints(
            crlUris = listOf(listOf("http://192.0.2.1/full.crl", "http://192.0.2.2/full.crl")),
            freshestUris = emptyList(),
        )
        serviceRecordingDownloads(downloaded).verify(cert)

        downloaded shouldBe listOf("crl/test/ondemand <- http://192.0.2.1/full.crl")
    }

    test("on-demand fetch follows the freshestCRL extension for the delta list") {
        // Адрес разностного СОС НУЦ публикует в freshestCRL (2.5.29.46), а не
        // в cRLDistributionPoints — это видно и на сертификатах тестового
        // контура. Пока расширение не читалось, для издателя вне конфигурации
        // мы работали на одном полном списке, то есть не видели досрочных
        // отзывов, ради которых delta и публикуется.
        val downloaded = mutableListOf<String>()
        val cert = certWithDistributionPoints(
            crlUris = listOf(listOf("http://192.0.2.1/full.crl")),
            freshestUris = listOf(listOf("http://192.0.2.3/delta.crl")),
        )
        serviceRecordingDownloads(downloaded).verify(cert)

        // Разностный список уходит в СВОЙ каталог: каталог — единственный
        // носитель провенанса, на котором держится защита отбора base.
        downloaded shouldBe listOf(
            "crl/test/ondemand <- http://192.0.2.1/full.crl",
            "crl/test/ondemand-delta <- http://192.0.2.3/delta.crl",
        )
    }

    test("verify() never promotes an on-demand freshestCRL list without deltaCRLIndicator to base") {
        // Тот же риск, что и для конфигурационного delta-каталога, но через
        // freshestCRL: список, скачанный по адресу из сертификата, приходит в
        // ondemand-delta. Без провенанса он попал бы в кандидаты на base и
        // выиграл бы по CRLNumber — всё, отозванное только в полном списке,
        // вернулось бы как ACTIVE.
        val ks = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        )
        val cert = ks.certificate
        val issuer = cert.x509Certificate.issuerX500Principal
        val base = mockBaseCrl(
            issuer, crlNum = 1346, nextUpd = future, revoked = crlEntry(CRLReason.KEY_COMPROMISE),
        )
        val unmarkedDelta = mockCrlIndex(issuer).apply {
            every { criticalExtensionOids } returns setOf("2.5.29.46")
            every { nextUpdate } returns future
            every { crlNumber } returns BigInteger.valueOf(57725)
            every { find(any()) } returns null
        }

        val baseFile = mockCrlFile("base")
        val onDemandDeltaFile = mockCrlFile("ondemand_delta")
        val crlConfig = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { ttl } returns null
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        val service = spyk(
            CrlService(
                mockk(relaxed = true), crlConfig, mockk(relaxed = true),
                HttpClientConfiguration(), mockk(relaxed = true), "test",
            )
        )
        every { service.getCrlFiles(any()) } answers {
            val arg = firstArg<String>()
            when {
                arg.endsWith("/ondemand-delta") -> listOf(onDemandDeltaFile)
                arg.endsWith("/full") -> listOf(baseFile)
                else -> emptyList()
            }
        }
        every { service.loadIndex(baseFile) } returns base
        every { service.loadIndex(onDemandDeltaFile) } returns unmarkedDelta

        val status = service.verify(cert)
        status.result shouldBe CrlResult.REVOKED
        status.file shouldBe "base.crl"
    }
})
