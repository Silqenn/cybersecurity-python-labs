# ЛР3, варіант 4: Облік подій автентифікації

Web API на FastAPI + SQLite (без ORM) для збереження підсумків
спостереження за автентифікацією. Один запис — кількість подій певного
типу за навчальний інтервал.

| Поле          | Значення                                                 |
|---------------|----------------------------------------------------------|
| `category_id` | тип події: `failed_login`, `blocked_account`, `mfa_failure` |
| `value`       | кількість подій, ціле число `>= 0`, одиниця `events`      |
| `status`      | стан перевірки спостереження: `new`, `in_progress`, `done` |
| поріг         | `20` events за інтервал                                  |

## Структура

```
labs/lab03/
├── main.py          # застосунок FastAPI, lifespan, /ping, /student
├── database.py      # з’єднання та виконання schema.sql
├── schema.sql       # готова схема для варіантів 4–6
├── repository.py    # параметризовані SQL-запити, транзакції
├── schemas.py       # моделі Pydantic
├── config.py        # одиниця, поріг, межі варіанта
├── seed.py          # початкове заповнення з data/seed.json
├── routers/         # маршрути /categories і /records
└── data/seed.json   # навчальні дані варіанта
```

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі
(Python 3.10+):

```
pip install -r requirements.txt
```

## База даних

```
python -m labs.lab03.database
python -m labs.lab03.seed
```

Перший запуск `seed` додає 3 категорії та 8 записів в одній транзакції.
Повторний запуск лише повідомляє, що база вже заповнена. Файл
`labs/lab03/data/lab3.sqlite3` створюється програмою й до Git не
додається; щоб почати з чистої бази, видаліть його та запустіть `seed`
знову.

## Запуск API

```
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

- Swagger UI: http://127.0.0.1:8000/docs
- OpenAPI-схема: http://127.0.0.1:8000/openapi.json

## Маршрути

| Метод і шлях                    | Відповідь                     |
|---------------------------------|-------------------------------|
| `GET /ping`                     | 200 `{"status": "ok"}`        |
| `GET /student`                  | 200 ПІБ, група, варіант       |
| `GET /categories`               | 200 список категорій          |
| `POST /categories`              | 201 / 409                     |
| `DELETE /categories/{id}`       | 204 / 404 / 409 (є записи)    |
| `GET /records`                  | 200 список з фільтрами        |
| `GET /records/{id}`             | 200 / 404                     |
| `POST /records`                 | 201 / 404 / 409               |
| `PUT /records/{id}`             | 200 / 404 / 409               |
| `DELETE /records/{id}`          | 204 / 404                     |
| `POST /records/bulk`            | 201 / 404 / 409, усі або жодного |

Параметри `GET /records`: `category_id` (> 0), `status`, `min_value`
(ціле >= 0), `q` (підрядок у `title`, 1–120 символів, з урахуванням
регістру), `limit` (1–100, типово 20), `offset` (>= 0). Фільтри
поєднуються через AND, результат упорядковано за `id`.

## Приклади запитів (Bash)

```
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5"
curl -i "http://127.0.0.1:8000/records?min_value=20"

curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V04-TEST","title":"Тестовий інтервал","category_id":1,"value":31,"status":"new"}'

curl -i -X PUT "http://127.0.0.1:8000/records/9" \
  -H "Content-Type: application/json" \
  -d '{"code":"V04-TEST","title":"Тестовий інтервал","category_id":3,"value":14,"status":"done"}'

curl -i -X DELETE "http://127.0.0.1:8000/records/9"
```

Пакет, який має бути скасовано повністю (`V04-01` уже є в базі),
очікувано `409`, запису `V04-ROLLBACK` у базі немає:

```
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V04-ROLLBACK","title":"Перший елемент","category_id":1,"value":4,"status":"new"},{"code":"V04-01","title":"Дублікат коду","category_id":2,"value":5,"status":"new"}]'
```

У Windows ті самі запити зручно виконати через Swagger UI.

## Перевірка стилю

```
ruff check labs/lab03
ruff format --check labs/lab03
```
