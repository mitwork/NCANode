package kz.ncanode.service

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.mockk.every
import io.mockk.mockk
import kz.gov.pki.kalkan.jce.provider.KalkanProvider
import kz.ncanode.TestResources
import kz.ncanode.configuration.HttpClientConfiguration
import kz.ncanode.configuration.SystemConfiguration
import kz.ncanode.configuration.crl.CrlConfiguration
import kz.ncanode.crl.CrlIndex
import kz.ncanode.dto.crl.CrlResult
import kz.ncanode.wrapper.KalkanWrapper
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpHeaders
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.time.Duration
import java.util.concurrent.Callable
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Ограничители дискового кэша CRL: потолок размера загрузки и вытеснение
 * on-demand кэша по LRU.
 *
 * Оба нужны из-за нестрогого режима (`NCANODE_CRL_STRICT=false`, дефолт), где
 * URL берётся из `cRLDistributionPoints` присланного сертификата: без потолка
 * такой сертификат заставляет сервер скачать файл произвольного размера, а без
 * вытеснения — накапливать по файлу на каждый новый URL.
 *
 * Здесь используется настоящий [DirectoryService] поверх временного каталога
 * (файлы реально создаются и удаляются); замокан только HTTP-клиент.
 */
class CrlServiceCacheLimitsTest : FunSpec({

    val kalkanWrapper = KalkanWrapper(KalkanProvider())
    val serviceType = "test"
    val onDemandDir = "crl/$serviceType/ondemand"

    fun httpClientReturning(response: HttpResponse<InputStream>): HttpClient =
        mockk<HttpClient>(relaxed = true).apply {
            every { send(any(), any<HttpResponse.BodyHandler<InputStream>>()) } returns response
        }

    fun response(
        body: InputStream,
        status: Int = 200,
        contentLength: Long? = null,
    ): HttpResponse<InputStream> {
        val headers = if (contentLength == null) {
            HttpHeaders.of(emptyMap()) { _, _ -> true }
        } else {
            HttpHeaders.of(mapOf("content-length" to listOf(contentLength.toString()))) { _, _ -> true }
        }
        return mockk<HttpResponse<InputStream>>(relaxed = true).apply {
            every { statusCode() } returns status
            every { body() } returns body
            every { this@apply.headers() } returns headers
        }
    }

    fun service(
        cacheDir: File,
        client: HttpClient = mockk(relaxed = true),
        sizeLimitMb: Int = 64,
        onDemandLimit: Int = 64,
        crlTtl: Int? = null,
        downloadTimeoutSeconds: Int = 0,
        directoryService: DirectoryService? = null,
    ): CrlService {
        val systemConfiguration = SystemConfiguration().apply { this.cacheDir = cacheDir.absolutePath }
        val crlConfiguration = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { isCacheEnabled } returns false
            every { isStrict } returns false
            every { maxSizeMb } returns sizeLimitMb
            every { downloadTimeout } returns downloadTimeoutSeconds
            every { onDemandMaxEntries } returns onDemandLimit
            every { ttl } returns crlTtl
            every { urlList } returns emptyMap()
            every { delta } returns null
        }
        return CrlService(
            directoryService = directoryService ?: DirectoryService(systemConfiguration),
            crlConfiguration = crlConfiguration,
            client = client,
            httpClientConfiguration = HttpClientConfiguration(),
            taskScheduler = mockk(relaxed = true),
            crlServiceType = serviceType,
        )
    }

    fun tempCacheDir(label: String): File =
        Files.createTempDirectory("ncanode-crl-limits-$label").toFile()

    fun downloadedFile(cacheDir: File, url: String): File =
        File(File(cacheDir, onDemandDir), kz.ncanode.util.sha1(url) + ".crl")

    // ---- потолок размера загрузки ----

    test("stores a CRL that fits within the size limit") {
        val cacheDir = tempCacheDir("fits")
        val payload = TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl")
        val url = "http://crl.example.kz/small.crl"

        service(cacheDir, client = httpClientReturning(response(ByteArrayInputStream(payload))))
            .downloadCrl(onDemandDir, URI(url).toURL())

        val stored = downloadedFile(cacheDir, url)
        stored.isFile shouldBe true
        stored.readBytes().contentEquals(payload) shouldBe true
    }

    test("aborts a download whose body grows past the size limit") {
        val cacheDir = tempCacheDir("oversize-body")
        // Сервер не объявил Content-Length — превышение видно только по ходу
        // чтения тела, значит обрывать нужно потоково.
        val body = ByteArrayInputStream(ByteArray(3 * 1024 * 1024))
        val url = "http://crl.example.kz/huge.crl"

        service(cacheDir, client = httpClientReturning(response(body)), sizeLimitMb = 1)
            .downloadCrl(onDemandDir, URI(url).toURL())

        val stored = downloadedFile(cacheDir, url)
        // Ни целевого файла, ни временного: за потолок на диск не попадает ничего.
        stored.exists() shouldBe false
        stored.parentFile.listFiles().orEmpty().filter { it.name.endsWith(".tmp") }.shouldBeEmpty()
    }

    test("refuses an oversized Content-Length without reading the body") {
        val cacheDir = tempCacheDir("oversize-header")
        // Если тело всё-таки будет прочитано — тест упадёт на этом исключении,
        // а не тихо пройдёт.
        val forbidden = object : InputStream() {
            override fun read(): Int = error("body must not be read when Content-Length is over the limit")
            override fun read(b: ByteArray, off: Int, len: Int): Int =
                error("body must not be read when Content-Length is over the limit")
        }
        val url = "http://crl.example.kz/declared-huge.crl"

        service(
            cacheDir,
            client = httpClientReturning(response(forbidden, contentLength = 512L * 1024 * 1024)),
            sizeLimitMb = 64,
        ).downloadCrl(onDemandDir, URI(url).toURL())

        downloadedFile(cacheDir, url).exists() shouldBe false
    }

    test("keeps downloading without a limit when maxSizeMb is not positive") {
        val cacheDir = tempCacheDir("no-limit")
        val payload = TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl")
        val url = "http://crl.example.kz/unlimited.crl"

        service(cacheDir, client = httpClientReturning(response(ByteArrayInputStream(payload))), sizeLimitMb = 0)
            .downloadCrl(onDemandDir, URI(url).toURL())

        downloadedFile(cacheDir, url).isFile shouldBe true
    }

    // ---- LRU on-demand кэша ----

    /** Кладёт в on-demand каталог файл с заданным именем, содержимым и mtime. */
    fun putOnDemand(cacheDir: File, name: String, bytes: ByteArray, modifiedAt: Long): File {
        val dir = File(cacheDir, onDemandDir).apply { mkdirs() }
        return File(dir, name).apply {
            writeBytes(bytes)
            setLastModified(modifiedAt)
        }
    }

    test("evicts least recently used on-demand CRLs together with their sidecars") {
        val cacheDir = tempCacheDir("evict")
        val now = System.currentTimeMillis()
        val realCrl = TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl")

        // Самый старый — настоящий CRL, у которого есть построенный индекс:
        // проверяем, что вместе с ним уходит и файл-спутник.
        val oldest = putOnDemand(cacheDir, "oldest.crl", realCrl, now - 3 * 60_000)
        CrlIndex.of(oldest)
        val oldestIndex = CrlIndex.indexFileFor(oldest)
        oldestIndex.isFile shouldBe true

        val middle = putOnDemand(cacheDir, "middle.crl", "filler".toByteArray(), now - 2 * 60_000)
        val newest = putOnDemand(cacheDir, "newest.crl", "filler".toByteArray(), now - 60_000)

        service(cacheDir, onDemandLimit = 2).enforceOnDemandLimit()

        oldest.exists() shouldBe false
        oldestIndex.exists() shouldBe false
        middle.isFile shouldBe true
        newest.isFile shouldBe true
    }

    test("spares an on-demand CRL that a verification actually used") {
        val cacheDir = tempCacheDir("spare-used")
        val now = System.currentTimeMillis()

        // Настоящий CRL с самым старым mtime: по одному лишь времени загрузки
        // он ушёл бы первым. Но он пригодится при проверке — и должен остаться.
        val used = putOnDemand(
            cacheDir, "used.crl",
            TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl"),
            now - 10 * 60_000,
        )
        val idleOne = putOnDemand(cacheDir, "idle1.crl", "filler".toByteArray(), now - 2 * 60_000)
        val idleTwo = putOnDemand(cacheDir, "idle2.crl", "filler".toByteArray(), now - 60_000)

        val crlService = service(cacheDir, onDemandLimit = 2)
        val certificate = kalkanWrapper.read(
            TestResources.loadAsBase64("p12/individual_valid.p12"), null, TestResources.P12_PASSWORD,
        ).certificate

        // Сертификат выпущен тем же CA, что и used.crl — CRL пригождается,
        // мусорные файлы отбрасываются как нечитаемые. Вердикт EXPIRED, а не
        // ACTIVE: fixture давно вне своего периода действия (п. 18 приказа
        // №500/НҚ). Для этого теста важно другое — что список пригодился и
        // потому отмечен как использованный.
        crlService.verify(certificate).result shouldBe CrlResult.EXPIRED

        crlService.enforceOnDemandLimit()

        used.isFile shouldBe true
        // Вытеснен самый давний из непригодившихся.
        idleOne.exists() shouldBe false
        idleTwo.isFile shouldBe true
    }

    test("counts both on-demand caches against a single limit") {
        // Списки, скачанные по freshestCRL, лежат в отдельном каталоге — иначе
        // delta без deltaCRLIndicator выглядела бы обычным списком при отборе
        // base. Но кэш это один, и потолок у него общий: иначе разностные
        // копились бы мимо ограничения.
        val cacheDir = tempCacheDir("two-dirs")
        val now = System.currentTimeMillis()
        val oldestFull = putOnDemand(cacheDir, "full-old.crl", "filler".toByteArray(), now - 3 * 60_000)
        val newerFull = putOnDemand(cacheDir, "full-new.crl", "filler".toByteArray(), now - 60_000)
        val deltaDirFile = File(cacheDir, "crl/$serviceType/ondemand-delta").apply { mkdirs() }
        val delta = File(deltaDirFile, "delta.crl").apply {
            writeBytes("filler".toByteArray())
            setLastModified(now)
        }

        service(cacheDir, onDemandLimit = 2).enforceOnDemandLimit()

        // Три файла на два места: уходит самый давний, независимо от каталога.
        oldestFull.exists() shouldBe false
        newerFull.isFile shouldBe true
        delta.isFile shouldBe true
    }

    // ---- бюджет времени на загрузку ----

    fun capturingClient(requests: MutableList<HttpRequest>): HttpClient =
        mockk<HttpClient>(relaxed = true).apply {
            every { send(capture(requests), any<HttpResponse.BodyHandler<InputStream>>()) } returns
                response(ByteArrayInputStream(TestResources.loadBytes("crl/nca_gost2022_test-2025-04.crl")))
        }

    test("a CRL download gets its own time budget, not the shared request timeout") {
        // Общий requestTimeout (30 с) считает весь обмен целиком: 20-МБ список
        // на медленном канале в него не укладывался.
        val requests = mutableListOf<HttpRequest>()
        service(tempCacheDir("timeout"), client = capturingClient(requests), downloadTimeoutSeconds = 300)
            .downloadCrl(onDemandDir, URI("http://crl.example.kz/big.crl").toURL())

        requests.single().timeout().get() shouldBe Duration.ofSeconds(300)
    }

    test("without a CRL download budget the shared request timeout applies") {
        val requests = mutableListOf<HttpRequest>()
        service(tempCacheDir("timeout-default"), client = capturingClient(requests), downloadTimeoutSeconds = 0)
            .downloadCrl(onDemandDir, URI("http://crl.example.kz/big.crl").toURL())

        requests.single().timeout().get() shouldBe HttpClientConfiguration().requestTimeoutDuration
    }

    // ---- блокировки и временные файлы ----

    /** Держит монитор [lock] в отдельном потоке, пока не отработает [block]. */
    fun <T> whileAnotherThreadHolds(lock: Any, block: () -> T): T {
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = Thread {
            synchronized(lock) {
                held.countDown()
                release.await()
            }
        }.apply { isDaemon = true; start() }
        held.await()
        try {
            val result = Executors.newSingleThreadExecutor().let { executor ->
                try {
                    executor.submit(Callable { block() }).get(10, TimeUnit.SECONDS)
                } finally {
                    executor.shutdownNow()
                }
            }
            return result
        } finally {
            release.countDown()
            holder.join()
        }
    }

    test("a CRL cache update does not take the shared directory monitor") {
        // Его держал CaService.updateCache, пока через caCrlService.verify шёл
        // за монитором CA-CRL сервиса, а плановое обновление CA-CRL держало
        // свой монитор и ждало этот — взаимоблокировка. Прежний код здесь
        // ждал бы до таймаута.
        val cacheDir = tempCacheDir("no-directory-lock")
        val directoryService = DirectoryService(SystemConfiguration().apply { this.cacheDir = cacheDir.absolutePath })
        val crlService = service(cacheDir, crlTtl = 60, directoryService = directoryService)
        val configuration = mockk<CrlConfiguration>(relaxed = true).apply {
            every { isEnabled } returns true
            every { ttl } returns 60
            every { urlList } returns emptyMap()
        }

        whileAnotherThreadHolds(directoryService) {
            crlService.updateCache(true, configuration, "crl/$serviceType/full")
        }
    }

    test("on-demand eviction does not wait for a running cache update") {
        // Плановое обновление держит монитор сервиса на всё время загрузки
        // конфиг-CRL (боевой — 20 МБ). Проверка, которой после загрузки по CRL
        // DP понадобилось убрать лишнее, ждала бы его окончания.
        val cacheDir = tempCacheDir("eviction-lock")
        val now = System.currentTimeMillis()
        val oldest = putOnDemand(cacheDir, "a.crl", "filler".toByteArray(), now - 60_000)
        putOnDemand(cacheDir, "b.crl", "filler".toByteArray(), now)
        val crlService = service(cacheDir, onDemandLimit = 1)

        whileAnotherThreadHolds(crlService) { crlService.enforceOnDemandLimit() }

        oldest.exists() shouldBe false
    }

    test("stale temporary files are cleaned up, fresh ones are left to their writer") {
        // Временные имена теперь уникальны и следующей загрузкой не
        // перезаписываются: хвост аварийного завершения нужно подбирать.
        val cacheDir = tempCacheDir("stale-temp")
        val directory = File(cacheDir, onDemandDir).apply { mkdirs() }
        val now = System.currentTimeMillis()
        val stale = File(directory, "x.crl.123.tmp").apply {
            writeBytes(byteArrayOf(1))
            setLastModified(now - 2 * 60 * 60 * 1000)
        }
        val fresh = File(directory, "y.crl.456.tmp").apply { writeBytes(byteArrayOf(1)) }

        service(cacheDir).enforceOnDemandLimit()

        stale.exists() shouldBe false
        fresh.isFile shouldBe true
    }

    test("leaves the on-demand cache alone when the limit is not positive") {
        val cacheDir = tempCacheDir("unlimited")
        val now = System.currentTimeMillis()
        val first = putOnDemand(cacheDir, "a.crl", "filler".toByteArray(), now - 60_000)
        val second = putOnDemand(cacheDir, "b.crl", "filler".toByteArray(), now)

        service(cacheDir, onDemandLimit = 0).enforceOnDemandLimit()

        first.isFile shouldBe true
        second.isFile shouldBe true
    }
})
