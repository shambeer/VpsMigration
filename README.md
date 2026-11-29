# VPS Migration

Установщик и мигратор VPN для Linux VPS. Запускается на компьютере администратора и управляет серверами через SSH.

[Начать работу](#быстрый-запуск) · [Инструкция](scripts/migration/README.md) · [Возможности](docs/functional-requirements.md) · [Порты](docs/ports.md) · [Тестирование](scripts/qa/README.md)

## Быстрый запуск

Нужны Python 3.11+ и OpenSSH на компьютере. Для Linux-запускателя также нужны Bash и curl. Клонирование не обязательно.

**Windows PowerShell**

```powershell
& ([scriptblock]::Create((New-Object Net.WebClient).DownloadString('https://github.com/shambeer/VpsMigration/releases/latest/download/run.ps1')))
```

**Linux / WSL**

```bash
curl -fsSL https://github.com/shambeer/VpsMigration/releases/latest/download/run.sh | bash
```

Запускатели скачивают пакет и проверяют SHA-256. Перед выполнением скачанного скрипта можно сохранить его и прочитать. Проверка пакета без подключения к VPS: добавить `--check` в PowerShell или `| bash -s -- --check` для Bash.

## Что выбрать в меню

| Режим | Назначение |
| --- | --- |
| 1. Новая установка | Развернуть набор на чистом VPS |
| 2. Миграция | Перенести поддерживаемую полную копию на чистый VPS |
| 3. Только копия | Сохранить образы, конфигурации и данные поддерживаемого набора |
| 4. Обслуживание | Обновить пакеты ОС или выполнить выборочную очистку |
| 5. Всё включено | Развернуть полный набор с общей выдачей через Sub-Store |

Схема подключения: один VPS или основной VPS через отдельный relay. Для установки необходимы root-доступ по ключу и подготовленный DNS. Изменения требуют подтверждений в мастере.

## Состав

- AmneziaWG, Amnezia XRay и Telegram-прокси.
- WireGuard, OpenVPN, Shadowsocks и Hysteria2.
- VLESS TLS / REALITY с Vision, XHTTP и дополнительным выходом WARP.
- 3x-ui, 3DP с PostgreSQL и Sub-Store.
- Конфиги, строки, подписки и общая страница для ролей personal/shared.

Наличие протокола в программе не гарантирует поддержку конкретным клиентом или доступность в каждой сети. Панели не управляют автоматически всеми standalone-профилями. Полный список ограничений — в [карте возможностей](docs/functional-requirements.md).

## Работа из исходников

```bash
python -X utf8 scripts/migration/migrate.py
python -X utf8 scripts/qa/run.py
```

При обрыве используйте команду `resume_command` из сохранённого `session.json`. Не запускайте новую установку поверх незавершённой операции. [Продолжение операции](scripts/migration/README.md#продолжение-операции).

## README по разделам

| Раздел | README |
| --- | --- |
| Документация и навигация | [docs/README.md](docs/README.md) |
| Обзор инструментов | [scripts/README.md](scripts/README.md) |
| Установка и миграция | [scripts/migration/README.md](scripts/migration/README.md) |
| Сбор данных и контекста | [scripts/dev/README.md](scripts/dev/README.md) |
| Тестирование | [scripts/qa/README.md](scripts/qa/README.md) |
| Сборка и публикация | [scripts/release/README.md](scripts/release/README.md) |
| Шаблоны конфигураций | [config/README.md](config/README.md) |
| Образы контейнеров | [images/README.md](images/README.md) |
| Совместимость старой стартовой страницы | [PUBLIC_README.md](scripts/migration/PUBLIC_README.md) |

## Документация

| Задача | Документ |
| --- | --- |
| Подготовить VPS, установить или перенести набор | [Руководство](scripts/migration/README.md) |
| Понять ограничения и статус функций | [Карта требований](docs/functional-requirements.md) |
| Проверить назначение портов | [Порты](docs/ports.md) |
| Раздать подписки и файлы | [Выдача доступов](docs/reports/verified-status-20261128.md) |
| Запустить тесты | [QA](scripts/qa/README.md) |
| Собрать и опубликовать релиз | [Публикация](scripts/release/README.md) |

Персональные конфиги, адреса, ключи, журналы и бэкапы не должны попадать в этот публичный репозиторий. Исключение файла из Git не является шифрованием.
