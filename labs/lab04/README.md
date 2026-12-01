# ЛР4, варіант 4: запис CVE з NVD і перевірка за правилом

Консольна утиліта шукає запис у NVD CVE API 2.0 за ідентифікатором
CVE, перевіряє відповідь, вибирає оцінку CVSS v3.1 і формує JSON-звіт.
Тести перевіряють ту саму програму без звернень до мережі.

## Правило варіанта 4

Відсутність потрібної взаємодії користувача:

```
score >= 8.0  і  cvssData.userInteraction == "NONE"  ->  review
```

Обидві умови беруться з однієї вибраної оцінки v3.1: перша з
`type="Primary"`, а якщо такої немає — перша в списку.

| decision            | коли                                                      |
|---------------------|-----------------------------------------------------------|
| `not_found`         | список `vulnerabilities` порожній                         |
| `rejected`          | `vulnStatus` дорівнює `Rejected` (оцінки не аналізуються) |
| `insufficient_data` | немає статусу, оцінки v3.1 або поля `userInteraction`     |
| `review`            | оцінка не менша за 8.0 і `userInteraction` = `NONE`       |
| `other`             | даних достатньо, але умова не виконується                 |

`other` і `insufficient_data` не означають, що вразливість безпечна.

## Структура

```
labs/lab04/
├── main.py           # аргументи, виклик функцій, повідомлення
├── api_client.py     # заголовки та один GET-запит
├── analysis.py       # перевірка даних і правило варіанта
├── data/
│   └── nvd_sample.json  # синтетична відповідь CVE-2099-10001
├── tests/            # тести аналізу, клієнта та CLI
└── README.md
```

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі
(Python 3.12+):

```
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (лише поодинокі ручні запити):

```
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна середовища `NVD_API_KEY`
непорожня, ключ передається в заголовку `apiKey` (не в URL):

```
$env:NVD_API_KEY = "ваш-ключ"
```

`--cve` має повністю збігатися з `CVE-[0-9]{4}-[0-9]{4,}`, регістр
важливий. Номер варіанта береться з `shared/student.py`.

## Формат звіту

У stdout виводиться один JSON-об'єкт; відсутні значення — `null`:

`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`,
`score`, `score_source`, `vector`, `rule` (`threshold`, `field`,
`expected`), `observed`, `decision`.

Коди завершення: `0` — звіт сформовано (зокрема `not_found` чи
`insufficient_data`), `1` — помилка отримання, читання чи перевірки
даних (повідомлення у stderr), `2` — неправильні аргументи або номер
варіанта.

## Перевірка

```
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

`tests/conftest.py` перед кожним тестом видаляє `NVD_API_KEY` і забороняє
справжні запити Requests, тож тести не звертаються до мережі.
