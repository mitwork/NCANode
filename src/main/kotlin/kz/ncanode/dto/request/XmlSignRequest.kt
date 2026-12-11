package kz.ncanode.dto.request

import jakarta.validation.Valid
import jakarta.validation.constraints.NotEmpty
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.tsp.TsaPolicy

class XmlSignRequest {
    @NotEmpty
    var xml: String = ""

    @NotEmpty
    var signers: List<@Valid SignerRequest> = emptyList()

    var isClearSignatures: Boolean = false

    var isTrimXml: Boolean = false

    /**
     * Уровень XAdES — поле запроса NCANode 3.5 (апстрим). Задан — подпись
     * делает `/xades/sign` (enveloped); `null` — прежний XMLDSIG.
     */
    var xadesLevel: AdesLevel? = null

    /** Политика TSA для XAdES-T и выше; без [xadesLevel] не используется. */
    var tsaPolicy: TsaPolicy? = null
}
