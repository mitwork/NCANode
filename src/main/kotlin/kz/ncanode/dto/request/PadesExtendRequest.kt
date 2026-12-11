package kz.ncanode.dto.request

import com.fasterxml.jackson.annotation.JsonAlias
import jakarta.validation.constraints.NotEmpty
import kz.ncanode.dto.ades.AdesLevel
import kz.ncanode.dto.tsp.TsaPolicy

/**
 * Повышение уровня готового PAdES-документа. Ключ не требуется — см.
 * [CadesExtendRequest].
 *
 * Доступны LT и LTA: они добавляются отдельными ревизиями файла. Уровень T
 * так добрать нельзя — метка времени подписи лежит внутри самой подписи, и
 * менять её содержимое после встраивания в PDF означало бы переподписать
 * документ.
 */
class PadesExtendRequest {
    @NotEmpty
    var pdf: String = ""

    /**
     * Требуемый уровень: LT или LTA. `padesLevel` — имя поля в
     * `POST /pdf/extend` апстрима (NCANode 3.5).
     */
    @field:JsonAlias("padesLevel")
    var level: AdesLevel = AdesLevel.LT

    /** Политика TSA; применяется к добавляемым меткам. */
    var tsaPolicy: TsaPolicy? = null
}
