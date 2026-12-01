"""ЛР4, варіант 4: запис CVE з NVD і JSON-звіт за правилом варіанта.

Запуск з кореня репозиторію:
    python -m labs.lab04.main --cve CVE-2099-10001 \\
        --input labs/lab04/data/nvd_sample.json
    python -m labs.lab04.main --cve CVE-2021-44228

Коди завершення: 0 — звіт сформовано, 1 — помилка отримання, читання
чи перевірки даних, 2 — неправильні аргументи або номер варіанта.
"""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def cve_id(value: str) -> str:
    """Тип аргументу --cve: повний збіг із шаблоном, регістр важливий."""
    if CVE_PATTERN.fullmatch(value) is None:
        msg = f"некоректний ідентифікатор CVE: {value!r}"
        raise argparse.ArgumentTypeError(msg)
    return value


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Розібрати аргументи; за помилки argparse завершує роботу з кодом 2."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD і JSON-звіт за варіантом.",
    )
    parser.add_argument(
        "--cve", required=True, type=cve_id, help="напр. CVE-2021-44228"
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальна відповідь NVD (JSON); без неї — запит до NVD",
    )
    return parser.parse_args(argv)


def load_response(path: Path) -> Any:
    """Прочитати локальну відповідь NVD з UTF-8 JSON-файла."""
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def error(message: str) -> int:
    """Вивести пояснення у stderr і повернути код 1."""
    print(f"Помилка: {message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    """Отримати дані, перевірити їх, вивести звіт; повернути код."""
    variant = VARIANT_NUMBER
    if isinstance(variant, bool) or not isinstance(variant, int):
        variant = None
    if variant is None or not 1 <= variant <= 15:
        print(
            "Помилка: VARIANT_NUMBER має бути цілим числом від 1 до 15.",
            file=sys.stderr,
        )
        return 2
    args = parse_args(argv)

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    # Порядок важливий: підкласи раніше за батьківські винятки
    except requests.exceptions.Timeout:
        return error("NVD не відповів вчасно (таймаут).")
    except requests.exceptions.ConnectionError:
        return error("не вдалося з'єднатися з NVD.")
    except requests.exceptions.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "?"
        return error(f"NVD повернув HTTP-помилку {code}.")
    except requests.exceptions.JSONDecodeError:
        return error("відповідь NVD не є коректним JSON.")
    except api_client.UnexpectedStatusError as exc:
        return error(f"NVD повернув неочікуваний статус {exc.status_code}.")
    except requests.exceptions.RequestException:
        return error("запит до NVD не виконано.")
    except json.JSONDecodeError:
        return error(f"файл {args.input} не є коректним JSON.")
    except UnicodeDecodeError:
        return error(f"файл {args.input} не в кодуванні UTF-8.")
    except OSError:
        return error(f"не вдалося прочитати файл {args.input}.")
    except ValueError as exc:
        return error(f"некоректні дані: {exc}.")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
