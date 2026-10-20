# Лабораторна робота №2

**Варіант 4: Парсер логів аутентифікації SSH / Linux Auth Log.**
Утиліта виявляє спроби підбору паролів (bruteforce) у файлі `auth.log`.

## Встановлення

З кореня репозиторію, в активованому середовищі з ЛР №1:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Структура

```
labs/lab02/
├── __init__.py
├── main.py        # команди demo та analyze
├── task1.py       # класи User, Admin, Session, AuditLog, UserAccount
├── task2.py       # аналізатор auth.log (варіант 4)
├── README.md
└── data/
    └── data_v04/
        └── auth.log   # вхідний журнал SSH
```

Вхідний файл: `data/data_v04/auth.log` з архіву `lab2_data.zip` (20 рядків).
Формат рядка (класичний syslog):

```
Sep 27 14:00:00 server01 sshd[2750]: Failed password for admin from 203.0.113.77 port 53000 ssh2
Sep 27 14:05:00 server01 sshd[1708]: Accepted password for admin from 203.0.113.77 port 53100 ssh2
```

Також підтримується формат з ISO-часом (`2026-09-27T14:00:00+00:00 ...`).
У syslog немає року, тому рік береться з дати зміни файлу.

Враховуються лише події `Failed password` та `Accepted password`
(у тому числі `for invalid user`), інші рядки журналу пропускаються.

## Запуск

Усі команди виконуються з кореня репозиторію.

Завдання 1 (демонстрація класів):

```powershell
python -m labs.lab02.main demo
```

Завдання 2 (аналіз журналу):

```powershell
python -m labs.lab02.main analyze --auth-log labs/lab02/data/data_v04/auth.log
python -m labs.lab02.main analyze --auth-log labs/lab02/data/data_v04/auth.log --threshold 5 --window-min 5 --output-json labs/lab02/data/blocklist_ips.json
```

## Параметри CLI (`analyze`)

| Параметр | Обов'язковий | За замовч. | Опис |
|---|---|---|---|
| `--auth-log` | так | — | шлях до файлу `auth.log` |
| `--threshold` | ні | 5 | тривога, якщо з однієї IP невдалих спроб **більше** за поріг |
| `--window-min` | ні | 5 | часове вікно в хвилинах |
| `--output-json` | ні | — | шлях до JSON-звіту з blocklist |

Алгоритм: невдалі спроби групуються за IP (`defaultdict`), для кожної IP
ковзним вікном шукається найбільша кількість спроб за `--window-min` хвилин.
Якщо вона більша за `--threshold`, IP потрапляє до списку блокування.
Якщо з такої IP після невдалих спроб був успішний вхід (`Accepted password`),
утиліта додатково повідомляє про ймовірно зламаний обліковий запис (CRITICAL).

Результат на даних варіанта (`--threshold 5 --window-min 5`):

```
[ERROR] Bruteforce Detected! IP: 203.0.113.77    | Total Failures: 7 | Peak: 7 in 5 min | Target Users: admin
[CRITICAL] Successful login after bruteforce! IP: 203.0.113.77 | User: admin
```

## Поведінка при помилках

| Ситуація | Результат |
|---|---|
| файл не існує | `[ERROR] Файл не знайдено: ...`, код виходу 1 |
| немає подій SSH у файлі | `[ERROR] У файлі немає подій ...`, код виходу 1 |
| `--threshold 0`, `--window-min abc` | помилка argparse з поясненням, код виходу 2 |
| рядок з подією, але нерозпізнаним часом | `[WARNING]` з номером рядка, рядок пропускається |
| не вдалося записати звіт | `[ERROR] Не вдалося зберегти звіт: ...`, код виходу 1 |

## Перевірка коду

```powershell
ruff check .
ruff format --check .
```
