# Проверки требований и рисков

[QA](../scripts/qa/README.md) · [Возможности](functional-requirements.md)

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
