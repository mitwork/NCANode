# README

По требованию  АО «НИТ» | НУЦ РК. Библиотеки `kalkancrypt-*.jar`/`knca_provider_jce_kalkan-*.jar` и `kalkancrypt-xmldsig-*.jar`
Были удалены из репозитория, поэтому для компиляции Вам необходимо сюда подставить библиотеки
из комплекта разработчика (SDK).

Нужные файлы из SDK 2.0 (`Java/`) и имена, под которыми их ждёт сборка:

- `provider/kalkancrypt-0.7.8-current.jar` → `knca_provider_jce_kalkan-0.7.8.jar`
- `xmldsig/kalkancrypt-xmldsig-0.5.jar` → `kalkancrypt-xmldsig-0.5.jar`

Сертифицированная сборка провайдера — `provider/kalkancrypt-0.7.6-certified.jar`.
Как её подставить и чем она отличается — в корневом `README.md`, раздел
«Сборка проекта».
