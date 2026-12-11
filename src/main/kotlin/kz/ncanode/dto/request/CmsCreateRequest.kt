package kz.ncanode.dto.request

import jakarta.validation.Valid
import jakarta.validation.constraints.NotEmpty
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.tsp.TsaPolicy

class CmsCreateRequest {
    var cms: String? = null
    var data: String? = null

    @NotEmpty
    var signers: List<@Valid SignerRequest> = emptyList()

    var isWithTsp: Boolean = false
    var tsaPolicy: TsaPolicy? = null
    var isDetached: Boolean = false

    /**
     * Уровень CAdES — поле запроса NCANode 3.5 (апстрим). Задан — подпись
     * делает `/cades/sign` (на `PATCH /cms/sign` и `/cms/sign/add` —
     * доподписание `PATCH /cades/sign`), `isWithTsp` при этом не действует:
     * метку определяет уровень. `null` — прежний CMS.
     */
    var cadesLevel: AdesLevel? = null
}
