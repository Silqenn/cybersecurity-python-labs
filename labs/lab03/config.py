"""Параметри варіанта 4: облік подій автентифікації."""

VARIANT_TITLE = "Облік подій автентифікації"
CATEGORY_NAMES = ("failed_login", "blocked_account", "mfa_failure")
RECORD_TITLE = "Інтервал автентифікації"

UNIT = "events"  # value — кількість подій за інтервал
THRESHOLD = 20  # поріг кількості подій
VALUE_MIN = 0
# найбільше ціле, що вміщується в INTEGER SQLite (інакше OverflowError)
INT_MAX = 2**63 - 1

BULK_MIN = 1
BULK_MAX = 100
LIMIT_DEFAULT = 20
LIMIT_MAX = 100
