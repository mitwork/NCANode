package kz.ncanode.controller

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kz.ncanode.TestResources
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.certificate.CertificateRevocation
import kz.ncanode.dto.request.CadesVerifyRequest
import kz.ncanode.dto.request.PadesVerifyRequest
import kz.ncanode.dto.request.XadesVerifyRequest
import kz.ncanode.service.CaService
import kz.ncanode.service.CadesService
import kz.ncanode.service.PadesService
import kz.ncanode.service.XadesService
import org.apache.pdfbox.pdmodel.PDDocument
import org.apache.pdfbox.pdmodel.PDPage
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.core.env.Environment
import org.springframework.test.context.ActiveProfiles
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.node.ObjectNode
import java.io.ByteArrayOutputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.Base64

/**
 * Запросы в форме NCANode 3.5 (апстрим, `ncanode-kz/NCANode`) по HTTP.
 *
 * Апстрим ввёл уровни AdES полями старых эндпойнтов (`cadesLevel`,
 * `xadesLevel`, `padesLevel`) и путями `/cms/extend`, `/pdf/extend`,
 * `/jws/sign/add`. Раньше поля уровня у нас молча игнорировались — Jackson
 * пропускает неизвестные свойства, — и клиент, попросивший T, получал простую
 * подпись с ответом 200. Поэтому каждая подпись здесь проверяется нашими
 * AdES-сервисами: важен уровень, а не код ответа.
 *
 * Тело запроса — дословно то, что шлёт клиент апстрима; проверяются и пути, и
 * имена полей JSON.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class UpstreamCompatHttpTest(
    @param:Autowired private val environment: Environment,
    @param:Autowired private val caService: CaService,
    @param:Autowired private val cadesService: CadesService,
    @param:Autowired private val xadesService: XadesService,
    @param:Autowired private val padesService: PadesService,
) : FunSpec({

    beforeSpec { caService.updateCache(true) }

    val http = HttpClient.newHttpClient()
    val mapper = ObjectMapper()

    fun send(method: String, path: String, body: Any): HttpResponse<String> {
        val port = environment.getRequiredProperty("local.server.port")
        val request = HttpRequest.newBuilder(URI("http://localhost:$port$path"))
            .header("Content-Type", "application/json")
            .method(method, HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
            .build()
        return http.send(request, HttpResponse.BodyHandlers.ofString())
    }

    fun post(path: String, body: Any) = send("POST", path, body)

    fun ok(response: HttpResponse<String>): JsonNode {
        response.statusCode() shouldBe 200
        return mapper.readTree(response.body())
    }

    fun signer(p12: String = "individual_valid.p12") = mapOf(
        "key" to TestResources.loadAsBase64("p12/$p12"),
        "password" to TestResources.P12_PASSWORD,
    )

    val data = Base64.getEncoder().encodeToString("upstream 3.5 client".toByteArray())

    fun cadesLevelOf(cms: String, detachedData: String? = null) =
        cadesService.verify(CadesVerifyRequest().apply { this.cms = cms; this.data = detachedData }).level

    // ---- CMS ----

    test("POST /cms/sign with cadesLevel produces a CAdES signature of that level") {
        val body = ok(post("/cms/sign", mapOf("data" to data, "signers" to listOf(signer()), "cadesLevel" to "T")))
        cadesLevelOf(body["cms"].stringValue()) shouldBe AdesLevel.T
    }

    test("POST /cms/extend raises a detached signature and returns a reached level unchanged") {
        // LT, а не T: T — значение `level` по умолчанию, и с ним тест прошёл бы
        // и без псевдонима `cadesLevel`.
        val signed = ok(
            post(
                "/cms/sign",
                mapOf("data" to data, "signers" to listOf(signer()), "detached" to true, "cadesLevel" to "B"),
            ),
        )["cms"].stringValue()

        val extended = ok(post("/cms/extend", mapOf("cms" to signed, "data" to data, "cadesLevel" to "LT")))
        val extendedCms = extended["cms"].stringValue()
        extended["level"].stringValue() shouldBe "LT"
        cadesLevelOf(extendedCms, data) shouldBe AdesLevel.LT

        // Апстрим на повтор и на уровень ниже отвечает той же подписью;
        // наш /cades/extend — 400.
        for (level in listOf("LT", "T")) {
            val again = ok(post("/cms/extend", mapOf("cms" to extendedCms, "data" to data, "cadesLevel" to level)))
            again["cms"].stringValue() shouldBe extendedCms
        }
        post("/cades/extend", mapOf("cms" to extendedCms, "data" to data, "level" to "LT")).statusCode() shouldBe 400
    }

    test("POST /cms/sign/add with cadesLevel co-signs on that level instead of refusing") {
        // Апстрим здесь отвечает 400; у нас доподписание на уровне есть.
        val first = ok(
            post("/cms/sign", mapOf("data" to data, "signers" to listOf(signer()), "cadesLevel" to "B")),
        )["cms"].stringValue()

        val both = ok(
            post(
                "/cms/sign/add",
                mapOf("cms" to first, "signers" to listOf(signer("legal_ceo_valid.p12")), "cadesLevel" to "B"),
            ),
        )["cms"].stringValue()

        val verified = cadesService.verify(CadesVerifyRequest().apply { cms = both })
        verified.signers.size shouldBe 2
        verified.level shouldBe AdesLevel.B
    }

    // ---- XML ----

    test("POST /xml/sign with xadesLevel produces a XAdES signature of that level") {
        val body = ok(
            post(
                "/xml/sign",
                mapOf("xml" to "<doc><data>upstream</data></doc>", "signers" to listOf(signer()), "xadesLevel" to "T"),
            ),
        )
        xadesService.verify(XadesVerifyRequest().apply { xml = body["xml"].stringValue() }).level shouldBe AdesLevel.T
    }

    test("POST /xml/sign with xadesLevel and referenceUri is refused, not signed partially") {
        val response = post(
            "/xml/sign",
            mapOf(
                "xml" to """<doc><data Id="x">upstream</data></doc>""",
                "signers" to listOf(signer() + ("referenceUri" to "#x")),
                "xadesLevel" to "B",
            ),
        )
        response.statusCode() shouldBe 400
        response.body() shouldContain "referenceUri"
    }

    // ---- PDF ----

    val pdf: String by lazy {
        PDDocument().use { document ->
            document.addPage(PDPage())
            val out = ByteArrayOutputStream()
            document.save(out)
            Base64.getEncoder().encodeToString(out.toByteArray())
        }
    }

    test("POST /pdf/sign with padesLevel, then POST /pdf/extend to LTA; a reached level comes back unchanged") {
        // LTA, а не LT: LT — значение `level` по умолчанию, и с ним тест прошёл
        // бы и без псевдонима `padesLevel`.
        val signed = ok(
            post(
                "/pdf/sign",
                mapOf(
                    "pdf" to pdf,
                    "signers" to listOf(mapOf("signer" to signer(), "reason" to "upstream")),
                    "padesLevel" to "T",
                ),
            ),
        )["pdf"].stringValue()
        val signedResult = padesService.verify(PadesVerifyRequest().apply { this.pdf = signed })
        signedResult.level shouldBe AdesLevel.T
        signedResult.signatures.single().signer?.reason shouldBe "upstream"

        val extended = ok(post("/pdf/extend", mapOf("pdf" to signed, "padesLevel" to "LTA")))["pdf"].stringValue()
        padesService.verify(
            PadesVerifyRequest().apply {
                this.pdf = extended
                revocationCheck = setOf(CertificateRevocation.OCSP, CertificateRevocation.CRL)
            },
        ).level shouldBe AdesLevel.LTA

        for (level in listOf("LTA", "LT")) {
            val again = ok(post("/pdf/extend", mapOf("pdf" to extended, "padesLevel" to level)))
            again["pdf"].stringValue() shouldBe extended
        }
        // Наш путь на тот же повтор отвечает 400 — расхождение намеренное.
        post("/pades/extend", mapOf("pdf" to extended, "level" to "LTA")).statusCode() shouldBe 400
        // B и T добавить к готовому PDF нельзя — как и в оригинале, 400.
        post("/pdf/extend", mapOf("pdf" to signed, "padesLevel" to "T")).statusCode() shouldBe 400
    }

    // ---- JWS ----

    test("POST /jws/sign/add adds a signature like PATCH /jws/sign") {
        val jwsSigner = signer() + ("alg" to "GG2015")
        val first = ok(post("/jws/sign", mapOf("payload" to mapOf("sub" to "upstream"), "signers" to listOf(jwsSigner))))
        val jws = first["jws"] as ObjectNode

        val both = ok(
            post(
                "/jws/sign/add",
                mapOf("jws" to jws, "signers" to listOf(signer("legal_ceo_valid.p12") + ("alg" to "GG2015"))),
            ),
        )
        both["jws"]["signatures"].size() shouldBe 2
    }
})
