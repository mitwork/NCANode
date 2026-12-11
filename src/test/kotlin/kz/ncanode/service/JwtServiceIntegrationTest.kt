package kz.ncanode.service

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldHaveSize
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldStartWith
import io.kotest.assertions.throwables.shouldThrow
import kz.ncanode.TestResources
import kz.ncanode.dto.request.JwtDecodeBatchRequest
import kz.ncanode.dto.request.JwtDecodeRequest
import kz.ncanode.dto.request.JwtEncodeBatchRequest
import kz.ncanode.dto.request.JwtEncodeRequest
import kz.ncanode.dto.response.JwtDecodeResponse
import kz.ncanode.exception.ClientException
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.test.context.ActiveProfiles

@SpringBootTest
@ActiveProfiles("test")
class JwtServiceIntegrationTest(
    @param:Autowired private val jwtService: JwtService,
    @param:Autowired private val caService: CaService,
) : FunSpec({


    beforeSpec { caService.updateCache(true) }

    fun encodeRequest(p12: String, payloadClaims: Map<String, Any?>) = JwtEncodeRequest().apply {
        key = TestResources.loadAsBase64("p12/$p12")
        password = TestResources.P12_PASSWORD
        jwt = JwtEncodeRequest.JwtRequest().apply {
            header = JwtEncodeRequest.JwtHeader().apply {
                alg = "GG2015"
                typ = "JWT"
            }
            payload = JwtEncodeRequest.JwtPayload().apply {
                payloadClaims.forEach { (k, v) -> setClaim(k, v) }
            }
        }
    }

    // cert-base64 из p12 (нужен для decode). JDK KeyStore через KalkanProvider.
    fun certBase64Of(p12Name: String): String {
        val ks = java.security.KeyStore.getInstance(
            "PKCS12", kz.gov.pki.kalkan.jce.provider.KalkanProvider.PROVIDER_NAME,
        )
        java.io.ByteArrayInputStream(
            java.util.Base64.getDecoder().decode(TestResources.loadAsBase64("p12/$p12Name"))
        ).use { ks.load(it, TestResources.P12_PASSWORD.toCharArray()) }
        val cert = ks.getCertificate(ks.aliases().nextElement())
        return java.util.Base64.getEncoder().encodeToString(cert.encoded)
    }

    test("encode GG2015 + decode roundtrip — valid signature, payload preserved") {
        val encoded = jwtService.encode(
            encodeRequest("individual_valid.p12", mapOf("sub" to "ncanode-test", "n" to 42))
        )
        encoded.jwt.shouldNotBeNull()
        // JWT — три base64-url-safe сегмента через точку, начинается с header.
        encoded.jwt!! shouldStartWith "eyJ"

        val decoded = jwtService.decode(JwtDecodeRequest().apply {
            jwt = encoded.jwt!!
            key = certBase64Of("individual_valid.p12")
        })

        decoded.valid shouldBe true
        val jwt = decoded.jwt.shouldNotBeNull()
        jwt.header.shouldNotBeNull()["alg"] shouldBe "GG2015"
        val payload = jwt.payload.shouldNotBeNull()
        payload.containsKey("sub") shouldBe true
        payload["sub"] shouldBe "ncanode-test"
    }

    test("encodeBatch + decodeBatch roundtrip: N tokens with one shared key") {
        // Готовим N JwtRequest'ов с разным sub.
        val jwts = listOf("alpha", "beta", "gamma").map { sub ->
            JwtEncodeRequest.JwtRequest().apply {
                header = JwtEncodeRequest.JwtHeader().apply { alg = "GG2015"; typ = "JWT" }
                payload = JwtEncodeRequest.JwtPayload().apply { setClaim("sub", sub) }
            }
        }

        val encoded = jwtService.encodeBatch(JwtEncodeBatchRequest().apply {
            this.jwts = jwts
            key = TestResources.loadAsBase64("p12/individual_valid.p12")
            password = TestResources.P12_PASSWORD
        })
        encoded.results shouldHaveSize 3
        encoded.results.forEach { it.status shouldBe 200; it.jwt.shouldNotBeNull() }

        // certBase64 из p12.
        val raw = java.io.ByteArrayInputStream(
            java.util.Base64.getDecoder().decode(TestResources.loadAsBase64("p12/individual_valid.p12"))
        )
        val keyStore = java.security.KeyStore.getInstance(
            "PKCS12", kz.gov.pki.kalkan.jce.provider.KalkanProvider.PROVIDER_NAME
        )
        keyStore.load(raw, TestResources.P12_PASSWORD.toCharArray())
        val cert = keyStore.getCertificate(keyStore.aliases().nextElement())
        val certBase64 = java.util.Base64.getEncoder().encodeToString(cert.encoded)

        val decoded = jwtService.decodeBatch(JwtDecodeBatchRequest().apply {
            this.jwts = encoded.results.map { it.jwt!! }
            key = certBase64
        })

        decoded.results shouldHaveSize 3
        decoded.results.forEachIndexed { i, item ->
            item.valid shouldBe true
            item.jwt.shouldNotBeNull().payload.shouldNotBeNull()["sub"] shouldBe listOf("alpha", "beta", "gamma")[i]
        }
    }

    test("decodeBatch: partial response — malformed JWT becomes 400 item, others verify") {
        val raw = java.io.ByteArrayInputStream(
            java.util.Base64.getDecoder().decode(TestResources.loadAsBase64("p12/individual_valid.p12"))
        )
        val keyStore = java.security.KeyStore.getInstance(
            "PKCS12", kz.gov.pki.kalkan.jce.provider.KalkanProvider.PROVIDER_NAME
        )
        keyStore.load(raw, TestResources.P12_PASSWORD.toCharArray())
        val cert = keyStore.getCertificate(keyStore.aliases().nextElement())
        val certBase64 = java.util.Base64.getEncoder().encodeToString(cert.encoded)

        val validToken = jwtService.encode(encodeRequest("individual_valid.p12", mapOf("k" to "v"))).jwt!!

        val response = jwtService.decodeBatch(JwtDecodeBatchRequest().apply {
            jwts = listOf(validToken, "not.a.valid.jwt")
            key = certBase64
        })

        response.results shouldHaveSize 2
        response.results[0].valid shouldBe true
        // Маршрут "не валидный JWT" — ClientException(400) внутри decode → ловится → valid=false + 400.
        response.results[1].valid shouldBe false
        response.results[1].status shouldBe 400
    }

    test("decode: tampered payload → valid=false (signature must be checked)") {
        // Крипто-негатив: без реальной проверки подписи этот тест бы прошёл как
        // valid=true. Берём валидный JWT, подменяем его payload на payload из
        // другого валидного JWT (тот же ключ) — структура корректна (JWT.decode
        // проходит), но подпись стоит над СТАРЫМ payload → verify обязан упасть.
        val a = jwtService.encode(encodeRequest("individual_valid.p12", mapOf("sub" to "alpha"))).jwt!!
        val b = jwtService.encode(encodeRequest("individual_valid.p12", mapOf("sub" to "beta"))).jwt!!
        val (ha, _, sa) = a.split(".")
        val pb = b.split(".")[1]
        val tampered = "$ha.$pb.$sa" // header+подпись от A, payload от B → mismatch

        val decoded = jwtService.decode(JwtDecodeRequest().apply {
            jwt = tampered
            key = certBase64Of("individual_valid.p12")
        })
        decoded.valid shouldBe false
    }

    test("decode: valid JWT verified with a DIFFERENT cert → valid=false") {
        // Крипто-негатив: JWT подписан individual_valid, проверяем cert'ом
        // legal_ceo_valid — подпись не должна сойтись.
        val token = jwtService.encode(encodeRequest("individual_valid.p12", mapOf("sub" to "x"))).jwt!!
        val decoded = jwtService.decode(JwtDecodeRequest().apply {
            jwt = token
            key = certBase64Of("legal_ceo_valid.p12")
        })
        decoded.valid shouldBe false
    }

    test("decode with malformed JWT throws ClientException") {
        val ex = try {
            jwtService.decode(JwtDecodeRequest().apply {
                jwt = "not.a.valid.jwt"
                key = java.util.Base64.getEncoder().encodeToString(
                    TestResources.loadBytes("ca/nca_gost2022_test.cer")
                )
            })
            null
        } catch (e: ClientException) {
            e
        }
        ex.shouldNotBeNull()
    }

    test("claims of every supported type survive the roundtrip") {
        // Каждый тип раскладывается в свою ветку builder'а. Перепутанная
        // ветка не ломает подпись — она молча меняет тип в токене, и ловится
        // это уже у потребителя, на разборе.
        val claims = mapOf(
            "строка" to "значение",
            "целое" to 42,
            "длинное" to 9_000_000_000L,
            "дробное" to 3.5,
            "флаг" to true,
            "пусто" to null,
            "список" to listOf(1, 2, 3),
            "объект" to linkedMapOf("роль" to "admin", "уровень" to 2, "права" to listOf("read", "write")),
        )

        val encoded = jwtService.encode(encodeRequest("individual_valid.p12", claims)).jwt.shouldNotBeNull()
        val decoded = jwtService.decode(
            JwtDecodeRequest().apply {
                jwt = encoded
                key = certBase64Of("individual_valid.p12")
            },
        )

        decoded.valid shouldBe true
        val payload = decoded.jwt.shouldNotBeNull().payload.shouldNotBeNull()
        payload["строка"] shouldBe "значение"
        payload["целое"] shouldBe 42
        payload["флаг"] shouldBe true
        // Объекты и массивы раньше уходили в токен строкой `toString()`:
        // "[1, 2, 3]" и "{роль=admin, ...}".
        payload["список"] shouldBe listOf(1, 2, 3)
        payload["объект"] shouldBe mapOf("роль" to "admin", "уровень" to 2, "права" to listOf("read", "write"))
        // null-claim не попадает в токен вовсе: пустое значение нечего подписывать.
        payload.containsKey("пусто") shouldBe false
    }

    test("a nested claim value java-jwt cannot represent is a client error, not 500") {
        // Целое больше Long Jackson отдаёт как BigInteger. На верхнем уровне
        // оно по-прежнему кладётся строкой, а внутри объекта java-jwt его
        // отвергает — значение пришло от клиента, значит 400.
        shouldThrow<ClientException> {
            jwtService.encode(
                encodeRequest(
                    "individual_valid.p12",
                    mapOf("объект" to mapOf("большое" to java.math.BigInteger("123456789012345678901234567890"))),
                ),
            )
        }
    }

    test("an unsupported algorithm name is a client error") {
        shouldThrow<ClientException> {
            jwtService.encode(
                encodeRequest("individual_valid.p12", mapOf("sub" to "x")).apply {
                    jwt.header.alg = "HS256"
                },
            )
        }
    }

    test("asking for an algorithm the key cannot do is a client error") {
        // Ключи НУЦ — ГОСТовые. Запрошенный RSA отсекается по типу ключа
        // сразу, а ES* — только на самой подписи: ГОСТовый ключ формально
        // реализует ECPublicKey. Разницы для клиента быть не должно: и то и
        // другое — ошибка запроса, а не сбой сервиса.
        listOf("RS256", "RS384", "RS512").forEach { algorithm ->
            val error = shouldThrow<ClientException> {
                jwtService.encode(
                    encodeRequest("individual_valid.p12", mapOf("sub" to "x")).apply {
                        jwt.header.alg = algorithm
                    },
                )
            }
            error.message.orEmpty() shouldContain algorithm
        }

        listOf("ES256", "ES384", "ES512").forEach { algorithm ->
            shouldThrow<ClientException> {
                jwtService.encode(
                    encodeRequest("individual_valid.p12", mapOf("sub" to "x")).apply {
                        jwt.header.alg = algorithm
                    },
                )
            }
        }
    }

    test("the algorithm named in someone else's token is checked against the key") {
        // alg в заголовке приходит извне. Семейство, которого ключ не умеет
        // вовсе, — ошибка запроса; подходящее по типу, но не сходящееся —
        // просто неверная подпись, и это ответ, а не отказ.
        val payload = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"sub":"x"}""".toByteArray())

        fun decodeWith(algorithm: String): JwtDecodeResponse {
            val header = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("""{"alg":"$algorithm","typ":"JWT"}""".toByteArray())
            return jwtService.decode(
                JwtDecodeRequest().apply {
                    jwt = "$header.$payload.c2ln"
                    key = certBase64Of("individual_valid.p12")
                },
            )
        }

        listOf("RS256", "RS384", "RS512", "HS256").forEach { algorithm ->
            shouldThrow<ClientException> { decodeWith(algorithm) }
        }
        listOf("ES256", "ES384", "ES512").forEach { algorithm ->
            decodeWith(algorithm).valid shouldBe false
        }
    }
})
