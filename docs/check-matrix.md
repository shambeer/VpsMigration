# Проверки требований и рисков

[Начало](../README.md) · [Все документы](README.md)


[QA](../scripts/qa/README.md) · [Возможности](functional-requirements.md)

## Содержание

- [Что проверяется автоматически](#что-проверяется-автоматически)
- [Команды](#команды)
- [Установка инструментов](#установка-инструментов)
- [Источники](#источники)
- [Клиентские политики FR-44–47](#клиентские-политики-fr-4447)
- [Полный каталог тестовых модулей](#полный-каталог-тестовых-модулей)
- [Документы: назначение и актуальность](#документы-назначение-и-актуальность)
- [Непокрытые или частично покрытые сценарии](#непокрытые-или-частично-покрытые-сценарии)

## Что проверяется автоматически

| Пункт | Проверки |
| --- | --- |
| Запускатели | test_launchers: версия Python, SHA-256, сбой загрузки, аргументы, non-TTY, очистка, тег релиза |
| SSH | test_ssh и test_resume: таймауты, keepalive, exit code, обрыв, ключи relay, та же systemd-задача |
| Миграция | test_migration/test_resume/test_relay: checkpoint, чистота цели, сохранение экспортов, порядок операций |
| Секреты | test_security, test_contracts, test_deep_contracts, test_assist: маскирование, приватные пути, отсутствие дампа в JSON |
| ОС и пути | Временные каталоги вне checkout, Unicode/UTF-8, пути с пробелами, матрица CI Windows/Linux |
| Ошибки | Коды возврата, timeout, неполные/повреждённые результаты, запрет ложного успеха |
| Статический анализ | static.py: Ruff, пять областей Mypy, Bandit, отдельный pip-audit |
| Smoke / CI | smoke.py: локальный --check, сборка, --check переносимого пакета; GitHub Actions |
| Git hooks | .pre-commit-config.yaml: публичный аудит, Ruff/Mypy, Bandit без --fix |

Это карта покрытия, а не утверждение, что все возможные ошибки исключены. Полный rollback VPS, реальные аварии диска, двухсерверный E2E, импорт телефона и нагрузка требуют отдельного окружения и согласования.

## Команды

```bash
python -X utf8 scripts/qa/run.py
python -X utf8 scripts/qa/run.py --group smoke
python -X utf8 scripts/qa/run.py --group offline
python -X utf8 scripts/qa/static.py --group dependencies --allow-network --audit-environment
```

Последняя команда проверяет установленное окружение выбранного Python, включая инструменты разработки. Она не проверяет Docker-образы, пакеты ОС или stdlib как стороннюю зависимость. Runtime проекта использует стандартную библиотеку; аудит dev-инструментов нельзя выдавать за проверку всего VPN-набора.

## Установка инструментов

Внешнее виртуальное окружение Python 3.12+:

```bash
python -m venv /path/outside/checkout/quality-env
/path/outside/checkout/quality-env/bin/python -m pip install -r requirements-quality.txt
```

В Windows используйте Scripts/python.exe. Укажите --tool-python, VPS_QUALITY_PYTHON или внешний файл ~/.vps-migration/quality-python с путём к интерпретатору. Без настройки используется текущий Python. Верхнеуровневые версии закреплены; это не полный lock всех транзитивных зависимостей.

Pre-commit-конфигурация добавлена, но hooks автоматически не устанавливаются. Для установки в выбранном окружении: python -m pre_commit install. Известные замечания анализаторов могут блокировать commit; они не скрываются исключениями или автоисправлением.

CI запускает тесты/сборку/smoke на push и pull_request. Статический анализ и сетевой аудит выбираются отдельно при workflow_dispatch. Замечания делают соответствующий job неуспешным. Создание workflow-файла не доказывает успешный запуск GitHub Actions.

## Источники

- [Bandit](https://bandit.readthedocs.io/en/latest/man/bandit.html).
- [pip-audit](https://github.com/pypa/pip-audit).
- [GitHub Actions для Python](https://docs.github.com/en/actions/tutorials/build-and-test-code/python).

## Клиентские политики FR-44–47

test_client_json.py проверяет восемью тестами RU/BitTorrent direct, отсутствие SSH bypass, full-tunnel override, block/DNS приоритет, конкретный резерв и одинаковый адрес, валидацию путей/политики, сохранность XHTTP/исходников, совместимость whitelist geodata и отдельную выдачу неподдерживаемых форматов. Это не реальный failover и не телефонный тест.

## Полный каталог тестовых модулей

Все перечисленные модули актуальны и остаются в стандартном локальном наборе. Имена похожих модулей не означают дублирование: например, test_snapshot проверяет структуру/извлечение, а test_restored_services — запуск восстановленного набора. QA test_launchers проверяет запускатели, test_ssh — SSH самого мигратора. Удалять их на основании совпадения темы нельзя.

| Модуль | Назначение |
| --- | --- |
| [scripts/migration/tests/test_removal.py](../scripts/migration/tests/test_removal.py) | Локальный план удаления, владение, зависимости, shared-ресурсы, purge/stop и отсутствие применения |
| [scripts/migration/tests/test_testing_ui.py](../scripts/migration/tests/test_testing_ui.py) | Все тесты в интерфейсе, команды, сетевое согласие, приватные результаты и полнота пакета |
| [scripts/migration/tests/test_builds.py](../scripts/migration/tests/test_builds.py) | Каталог, сборки, зависимости, порты, preview, legacy roundtrip, единое меню/маршрутизация/параметры/resume, редактор/группы/фильтры/undo/non-TTY, секреты и упаковка |
| [scripts/migration/tests/test_cleanup.py](../scripts/migration/tests/test_cleanup.py) | План очистки, резервирование перед удалением, ограничение целей |
| [scripts/migration/tests/test_client_json.py](../scripts/migration/tests/test_client_json.py) | RU/BitTorrent direct, DNS/block, XHTTP, конкретный резерв и неподдерживаемые форматы |
| [scripts/migration/tests/test_maintenance_cli.py](../scripts/migration/tests/test_maintenance_cli.py) | Подтверждения и параметры CLI обслуживания |
| [scripts/migration/tests/test_migration.py](../scripts/migration/tests/test_migration.py) | Установка, manifest, backup/restore, упаковка и защитные условия |
| [scripts/migration/tests/test_os_updates.py](../scripts/migration/tests/test_os_updates.py) | План обновления ОС, ошибки APT и подтверждения |
| [scripts/migration/tests/test_relay.py](../scripts/migration/tests/test_relay.py) | Двухсерверная топология, настройка и проверка relay на макетах |
| [scripts/migration/tests/test_restored_services.py](../scripts/migration/tests/test_restored_services.py) | Готовность базы, порядок старта, сбои и запрет повтора |
| [scripts/migration/tests/test_resume.py](../scripts/migration/tests/test_resume.py) | Checkpoint, повторное наблюдение задачи, неопределённые результаты |
| [scripts/migration/tests/test_security.py](../scripts/migration/tests/test_security.py) | SSH-защита, ключи, безопасные ошибки timeout/запуска, JSON worker и токены подписки через stdin |
| [scripts/migration/tests/test_selfsteal.py](../scripts/migration/tests/test_selfsteal.py) | Базовый набор Self-Steal и сохранение прежних VPN |
| [scripts/migration/tests/test_selfsteal_features.py](../scripts/migration/tests/test_selfsteal_features.py) | Транспорты, выдача, WARP и дополнительные возможности |
| [scripts/migration/tests/test_snapshot.py](../scripts/migration/tests/test_snapshot.py) | Структура архивов, ссылки, частичные ресурсы, перенос, EXDEV/ENOSPC и отказ финального журнала |
| [scripts/migration/tests/test_ssh.py](../scripts/migration/tests/test_ssh.py) | SSH/SCP, таймауты, ошибки и соединения |
| [scripts/qa/test_assist.py](../scripts/qa/test_assist.py) | Сбор краткого контекста, отчёты и ограничения удалённых действий |
| [scripts/qa/test_contracts.py](../scripts/qa/test_contracts.py) | Markdown, приватность, документация модулей, QA CLI и публикация |
| [scripts/qa/test_deep_contracts.py](../scripts/qa/test_deep_contracts.py) | Негативные сценарии планов, повторных запусков и разрешений |
| [scripts/qa/test_github_api.py](../scripts/qa/test_github_api.py) | HTTPS и обработка GitHub API без небезопасных перенаправлений |
| [scripts/qa/test_launchers.py](../scripts/qa/test_launchers.py) | Переносимые Bash/PowerShell-запускатели и проверки пакета |
| [scripts/qa/test_runner.py](../scripts/qa/test_runner.py) | План QA, зависимости, повторы и запрет действий без разрешения |
| [scripts/qa/test_static.py](../scripts/qa/test_static.py) | Запуск анализаторов, их ошибки и интерпретация результатов |

Модули запускаются через unittest discovery; количество случаев, подслучаев и пропусков смотреть в свежем журнале. Перечень автоматически сверяется с публикуемыми тестами, а состав checkout — с allowlist публикации. Этот контроль не доказывает полноту тестирования поведения.

## Документы: назначение и актуальность

| Документ | Как использовать |
| --- | --- |
| [Руководство](../scripts/migration/README.md), [требования](functional-requirements.md), [порты](ports.md), [хранение](storage.md) | Актуальные инструкции; обновлять при изменении поведения |
| [Выдача](reports/verified-status-20261128.md), [Sub-Store](reports/sub-store-compatibility-20261128.md), [политики JSON](upstream-configs-review.md) | Актуальная справка; дата в имени не означает устаревание |
| [Аудит миграции](migration-audit.md), [история качества](quality-progress.md), [Ruff](ruff-review.md) | Результаты отдельных этапов и открытые риски; числа не заменяют свежий запуск |
| [План](work-plan.md) | Незакрытая очередь; выполненный подэтап не закрывает всю область |
| [Интеграционный план](reports/linux-audit-20261128.md), [границы Self-Steal](reports/guide-coverage-20261128.md) | План и ограничения, а не подтверждение испытаний |

Старые пакеты, внешние первоисточники и приватные снимки не являются текущей инструкцией общего проекта. Они остаются только в приватном архиве; повторно тестировать сохранённую старую программу вместо текущей нельзя.

## Непокрытые или частично покрытые сценарии

- Отказ после фактического переноса до записи успешной стадии теперь покрыт локальной регрессией с реальным перемещением временного каталога. Автоматическое исправление этого состояния отсутствует; нужна сверка файловой системы.
- Полная автоматическая отмена всех Docker/host-операций и межсерверная миграция.
- EXDEV/ENOSPC и отказ финальной записи проверены инъекцией ошибок; реальные аварии диска/питания, две независимые точки failover, клиентский импорт и сети пользователя не подтверждены.
- Нагрузка, скорость и совместимость всех версий ОС/клиентов.

Наличие локальной симуляции не закрывает эти пункты. Серверные и разрушающие испытания согласовываются отдельно.

## Тесты в интерфейсе

Все тестовые модули доступны в пункте 13 главного меню. Отдельный test_testing_ui.py проверяет обнаружение модулей, allowlist команд, сетевое согласие, защиту журналов, статусы и комплектность пакета. Runtime Mypy получает пути QA/release/storage, потому что эти инструменты теперь используются упакованным CLI. [Навигация](interface.md#тестирование).

Смена SSH-порта: test_security.py и test_ssh.py проверяют новый endpoint, последовательность таймера/применения, откат файлов/правил, socket activation и отказ подтверждения через старый порт. Серверные команды моделируются; реальный VPS этим тестом не подтверждён.

Поиск забытого SSH-порта: test_ssh.py моделирует сокеты, фрагментированный/отсутствующий баннер, ограничение чтения и диапазона, запрет сети до подтверждения, исторические подсказки, неполное завершение и маршрутизацию меню 16. Никаких внешних сетевых проверок эти тесты не выполняют.

Регрессия реального сетевого поиска: SSH recovery отправляет только один клиентский идентификатор сразу после TCP-подключения, без аутентификации. Проверены повторный timeout и настоящий loopback-посредник, ожидающий первый пакет клиента.

Ручной SSH restore после commit: test_security.py — возврат файлов/своего firewall-правила, откат неудачного возврата, повторное подтверждение, посторонние правки, общий порт контейнера и занятость исходного порта; test_ssh.py — проверка записи, отмена, закрепление host key стандартного порта 22, проверка входа до commit и пункт 17.

Серверный этап SSH: существующий Ubuntu VPS с ssh.socket — переход 22→22222, два слушателя, switch/commit, manual rollback и настоящий 300-секундный callback с удалением временного слушателя, новый клиентский restore после commit, контроль исходных файлов/UFW/ключевого входа и неизменности 15 контейнеров. Пакеты не устанавливались; reboot, чистая установка, второй VPS и телефон этим этапом не покрыты.
