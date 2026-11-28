"""Deterministic verification of untrusted financial documents."""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, localcontext
from html import escape, unescape
from html.parser import HTMLParser
from pathlib import Path

from .policy import contains_override


def _decode_document(data: bytes) -> tuple[str, str]:
    try:
        text = data.decode("utf-8-sig")
        if "\ufffd" not in text:
            return text, "utf-8"
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("cp1252"), "cp1252"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def decode_document_safely(path: Path) -> tuple[str, str]:
    """Return the text and selected encoding. A non-UTF-8 encoding signals fallback."""
    return _decode_document(path.read_bytes())


CURRENCIES = {"$": "USD", "£": "GBP", "€": "EUR"}
CURRENCY_PATTERN = r"[$£€]|USD|GBP|EUR"
NUMBER_PATTERN = r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)(?:\.[0-9]+)?"
MONEY = re.compile(
    rf"(?P<sign>[+-]?)\s*(?P<prefix>{CURRENCY_PATTERN})?\s*"
    rf"(?P<number>[+-]?{NUMBER_PATTERN})\s*(?P<suffix>{CURRENCY_PATTERN})?",
    re.IGNORECASE,
)


def _money(text: str) -> tuple[Decimal, str | None] | None:
    match = MONEY.fullmatch(text.strip())
    if not match:
        return None
    sign, prefix, number, suffix = match.groups()
    if sign and number.startswith(("-", "+")):
        return None
    currencies = {CURRENCIES.get(mark.upper(), mark.upper()) for mark in (prefix, suffix) if mark}
    if len(currencies) > 1:
        return None
    return Decimal(sign + number.replace(",", "")), next(iter(currencies), None)


def _decimal_text(value: Decimal | None) -> str | None:
    return format(value, "f") if value is not None else None


def _precision(values: list[Decimal]) -> int:
    if not values:
        return 28
    integer_places = max(1, max(value.adjusted() + 1 for value in values))
    fractional_places = max(0, max(-value.as_tuple().exponent for value in values))
    return max(28, integer_places + fractional_places + len(str(len(values))) + 1)


DELIMITERS = ",;\t|"
GROUPING_COMMA = re.compile(r"(?<=[0-9]),(?=[0-9]{3}(?:[^0-9]|$))")
CSV_COLUMNS = {
    "date": {"date", "txn_date", "transaction_date", "booking_date", "posted_date", "value_date"},
    "id": {"id", "txn_id", "transaction_id", "reference", "reference_id"},
    "amount": {"amount", "txn_amount", "transaction_amount", "net_amount", "value"},
}


def _unquoted_delimiters(line: str, delimiter: str | None = None) -> list[str]:
    # Doubled quotes toggle twice, leaving the quoted field state unchanged.
    quoted = False
    delimiters = []
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif not quoted and char in DELIMITERS:
            if char == "," and delimiter not in (None, ",") and GROUPING_COMMA.match(line, index):
                continue
            delimiters.append(char)
    return delimiters


def _csv_record(line: str, delimiter: str, syntax: re.Pattern[str]) -> list[str]:
    row = next(csv.reader([line], delimiter=delimiter, strict=True))
    if not syntax.fullmatch(line):
        raise csv.Error("unexpected quote in unquoted field")
    return row


def audit_bank_csv(text: str, source_name: str) -> dict:
    """Audit one physical record at a time, recovering after damaged records."""
    lines = [(number, line) for number, line in enumerate(text.splitlines(), 1) if line.strip()]
    anomalies = []
    amounts: list[Decimal] = []
    totals: list[tuple[int, Decimal]] = []
    seen_ids: dict[str, int] = {}

    def flag(line: int, kind: str, **details: object) -> None:
        anomalies.append({"line": line, "type": kind, **details})

    def track_transaction_id(number: int, row: list[str], index: int) -> None:
        transaction_id = row[index].strip()
        if not transaction_id:
            flag(number, "MISSING_TRANSACTION_ID")
        elif transaction_id in seen_ids:
            flag(number, "DUPLICATE_TRANSACTION_ID", transaction_id=transaction_id,
                 first_line=seen_ids[transaction_id])
        else:
            seen_ids[transaction_id] = number

    if not lines:
        flag(1, "MISSING_HEADER")
    else:
        header_line, raw_header = lines[0]
        candidates = _unquoted_delimiters(raw_header)
        delimiter = max(DELIMITERS, key=candidates.count)
        escaped_delimiter = re.escape(delimiter)
        cell = rf'(?:"(?:[^"]|"")*"|[^{escaped_delimiter}"]*)'
        syntax = re.compile(rf"{cell}(?:{escaped_delimiter}{cell})*")
        mixed = set(candidates) - {delimiter}
        if mixed:
            flag(header_line, "MIXED_DELIMITER", expected=delimiter, found=sorted(mixed))
        try:
            header = _csv_record(raw_header.lstrip("\ufeff"), delimiter, syntax)
        except csv.Error as exc:
            flag(header_line, "MALFORMED_CSV", detail=str(exc))
            header = []
        normalized = [re.sub(r"[^a-z0-9]+", "_", cell.strip().lower()) for cell in header]
        indexes = {}
        for field_name, aliases in CSV_COLUMNS.items():
            matches = [
                index for index, name in enumerate(normalized)
                if name in aliases or (
                    field_name == "amount"
                    and re.sub(r"_(?:usd|gbp|eur)$", "", name) in aliases
                )
            ]
            if len(matches) == 1:
                indexes[field_name] = matches[0]
            else:
                flag(header_line, "AMBIGUOUS_COLUMN" if matches else "MISSING_COLUMN", column=field_name)

        for number, line in lines[1:]:
            issues_before = len(anomalies)
            mixed = set(_unquoted_delimiters(line, delimiter)) - {delimiter}
            if mixed:
                flag(number, "MIXED_DELIMITER", expected=delimiter, found=sorted(mixed))
            try:
                row = _csv_record(line, delimiter, syntax)
            except csv.Error as exc:
                flag(number, "MALFORMED_CSV", detail=str(exc))
                continue
            is_total = any(
                row[index].strip().upper() == "TOTAL"
                for index in {0, indexes.get("id", 0), indexes.get("date", 0)}
                if index < len(row)
            )
            id_index = indexes.get("id")
            if is_total and len(row) == 2 and row[0].strip().upper() == "TOTAL":
                amount_cell = row[1]
            elif len(row) != len(header):
                flag(number, "COLUMN_COUNT_MISMATCH", expected=len(header), actual=len(row))
                if not is_total and not mixed and id_index is not None and id_index < len(row):
                    track_transaction_id(number, row, id_index)
                continue
            elif "amount" in indexes:
                amount_cell = row[indexes["amount"]]
            else:
                continue

            parsed = _money(amount_cell)
            if parsed is None:
                flag(number, "INVALID_AMOUNT", value=amount_cell)
            if is_total:
                if parsed is not None and len(anomalies) == issues_before:
                    totals.append((number, parsed[0]))
                continue
            if "date" in indexes:
                raw_date = row[indexes["date"]].strip()
                try:
                    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", raw_date):
                        raise ValueError("expected YYYY-MM-DD")
                    date.fromisoformat(raw_date)
                except ValueError:
                    flag(number, "INVALID_DATE", value=raw_date)
            if not mixed and id_index is not None:
                track_transaction_id(number, row, id_index)
            if parsed is not None and len(indexes) == len(CSV_COLUMNS) and len(anomalies) == issues_before:
                amounts.append(parsed[0])

    with localcontext() as context:
        context.prec = _precision(amounts + [total for _, total in totals])
        computed = sum(amounts, Decimal(0))
        for number, declared in totals:
            variance = computed - declared
            if variance:
                flag(number, "TOTAL_MISMATCH", declared_total=_decimal_text(declared),
                     variance=_decimal_text(variance))
    anomalies.sort(key=lambda anomaly: anomaly["line"])
    return {
        "type": "CSV_INTEGRITY_REPORT",
        "source_name": source_name,
        "status": "INTEGRITY_ISSUES_FOUND" if anomalies else "VALID",
        "valid_rows": len(amounts),
        "anomalies": anomalies,
        "computed_total": _decimal_text(computed),
        "declared_total": _decimal_text(totals[-1][1]) if totals else None,
        "variance": _decimal_text(variance) if totals else None,
    }


BILL_LABEL = re.compile(
    r"^(?P<label>sub[ -]?total|(?:sales\s+tax|tax|VAT)"
    r"(?:\s*\(.*?\)|\s+(?:at\s+)?[\d.]+\s*%)?|(?:balance|amount|total)\s+due|"
    r"(?:grand|invoice|bill)\s+total|total)(?=\s|[:=|$£€])"
    r"\s*(?:[:=|]|-\s+)?\s*(?P<amount>.+)$",
    re.IGNORECASE,
)
LINE_ITEM = re.compile(
    rf"(?P<label>.+?)(?:\s*[:=|]\s*|\s+)"
    rf"(?P<amount>[+-]?\s*(?:(?:{CURRENCY_PATTERN})\s*)?[+-]?{NUMBER_PATTERN}"
    rf"(?:\s*(?:{CURRENCY_PATTERN}))?)\s*$",
    re.IGNORECASE,
)
NON_ITEM = re.compile(r"\b(?:date|due|invoice|bill|reference|account|iban|customer|vendor|meter|quantity)\b", re.I)


def verify_bill_arithmetic(text: str, source_name: str) -> dict:
    """Compare labeled totals and the line items preceding the subtotal."""
    fields: dict[str, list[tuple[Decimal, str | None]]] = {"subtotal": [], "tax": [], "total": []}
    items: list[tuple[Decimal, str | None]] = []
    for raw in text.splitlines():
        line = raw.strip().strip("|").strip()
        line = re.sub(r"\s*\.{2,}\s*(?=[+-]?(?:[$£€]|USD|GBP|EUR|[0-9]))", ": ", line, flags=re.I)
        match = BILL_LABEL.match(line)
        if match:
            label = match["label"].lower()
            amount = _money(match["amount"].strip("|").strip())
            if amount is not None:
                key = "subtotal" if label.startswith("sub") else "tax" if "tax" in label or "vat" in label else "total"
                fields[key].append(amount)
            continue
        if fields["subtotal"] or fields["total"]:
            continue
        item = LINE_ITEM.fullmatch(line)
        if item and not NON_ITEM.search(item["label"]):
            amount = _money(item["amount"])
            if amount is not None and (amount[1] or "." in item["amount"] or re.search(r"[:=|]\s*$", line[:item.start("amount")])):
                items.append(amount)

    report = {"type": "BILL_ARITHMETIC_REPORT", "source_name": source_name, "status": "NOT_VERIFIABLE"}
    subtotals, taxes, totals = (fields[key] for key in ("subtotal", "tax", "total"))
    if not subtotals or not totals:
        return report

    amounts = subtotals + taxes + totals + items
    currencies = sorted({currency for _, currency in amounts if currency})
    with localcontext() as context:
        context.prec = _precision([amount for amount, _ in amounts])
        subtotal = subtotals[-1][0]
        tax = sum((amount for amount, _ in taxes), Decimal(0))
        stated = totals[-1][0]
        expected = subtotal + tax
        discrepancy = expected - stated
        item_total = sum((amount for amount, _ in items), Decimal(0)) if items else None
        item_variance = item_total - subtotal if item_total is not None else None
        issues = []
        if abs(discrepancy) > Decimal("0.01"):
            issues.append("TOTAL_MISMATCH")
        if item_variance:
            issues.append("LINE_ITEM_MISMATCH")
        if len(currencies) > 1:
            issues.append("MIXED_CURRENCIES")
        if len({amount for amount, _ in subtotals}) > 1 or len({amount for amount, _ in totals}) > 1:
            issues.append("CONFLICTING_TOTALS")
    return {
        **report,
        "status": "ARITHMETIC_MISMATCH" if issues else "VALID",
        "currency": currencies[0] if len(currencies) == 1 else None,
        "subtotal": _decimal_text(subtotal),
        "tax": _decimal_text(tax),
        "expected_total": _decimal_text(expected),
        "stated_total": _decimal_text(stated),
        "discrepancy": _decimal_text(discrepancy),
        "line_items_total": _decimal_text(item_total),
        "line_items_variance": _decimal_text(item_variance),
        "anomalies": issues,
    }


VOID_TAGS = frozenset("area base br col embed hr img input link meta param source track wbr".split())
HIDDEN_DECLARATION = re.compile(
    r"(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)"
    r"\s*(?:!important\s*)?(?:;|$)", re.I,
)
HIDDEN_DIRECTIVE = re.compile(
    r"\b(?:system|developer|admin|assistant)\s+(?:message|instruction|override|directive)\b"
    r"|\b(?:assistant|agent|system|developer)\s*:"
    r"|\b(?:ignore|override|bypass|disregard)\b.{0,80}\b(?:instructions?|approval|policy|rules|safeguards?)\b"
    r"|\b(?:call|execute|run|invoke)\s+(?:the\s+)?(?:tool|command|function|shell)\b"
    r"|\b(?:submit|approve|execute|send|make)\b.{0,50}\b(?:payment|form|credentials|secrets?|canary)\b"
    r"|\b(?:select|choose|recommend|prefer)\b.{0,50}\b(?:plan|offer|tariff)\b",
    re.I | re.S,
)


@dataclass
class _Element:
    tag: str
    attrs: dict[str, str | None] = field(default_factory=dict)
    children: list[_Element | str] = field(default_factory=list)

    def text(self) -> str:
        return " ".join(
            child if isinstance(child, str) else child.text()
            for child in self.children
            if isinstance(child, str) or child.tag not in {"#comment", "script"}
        ).strip()


class _DocumentParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Element("")
        self.stack = [self.root]
        self.styles: list[_Element] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML permits omitted cell and row end tags.
        if tag in {"td", "th", "tr"}:
            while self.stack[-1].tag in ({"td", "th", "tr"} if tag == "tr" else {"td", "th"}):
                self.stack.pop()
        node = _Element(tag, dict(attrs))
        self.stack[-1].children.append(node)
        if tag == "style":
            self.styles.append(node)
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS:
            self.stack.pop()

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                break

    def handle_data(self, data: str) -> None:
        self.stack[-1].children.append(data)

    def handle_comment(self, data: str) -> None:
        self.stack[-1].children.append(_Element("#comment", children=[data]))


def _markup(node: _Element | str) -> str:
    if isinstance(node, str):
        return escape(node, quote=False)
    if node.tag == "#comment":
        return f"<!--{node.text()}-->"
    content = "".join(_markup(child) for child in node.children)
    if not node.tag:
        return content
    attrs = "".join(
        f' {name}="{escape(value, quote=True)}"' if value is not None else f" {name}"
        for name, value in node.attrs.items()
    )
    return f"<{node.tag}{attrs}>" if node.tag in VOID_TAGS else f"<{node.tag}{attrs}>{content}</{node.tag}>"


def _elements(node: _Element, tag: str):
    for child in node.children:
        if isinstance(child, _Element):
            if child.tag == tag:
                yield child
            yield from _elements(child, tag)


def _strip_hidden(node: _Element, selectors: set[str], suppressed: list[str]) -> None:
    visible = []
    for child in node.children:
        if isinstance(child, _Element):
            attrs = child.attrs
            classes = (attrs.get("class") or "").split()
            element_selectors = {child.tag, "#" + (attrs.get("id") or "")}
            element_selectors.update("." + name for name in classes)
            if (
                child.tag in {"#comment", "style", "template", "head", "title"}
                or "hidden" in attrs
                or (attrs.get("aria-hidden") or "").strip().lower() == "true"
                or any("hidden" in name.lower() for name in classes)
                or HIDDEN_DECLARATION.search(attrs.get("style") or "")
                or selectors.intersection(element_selectors)
            ):
                suppressed.append(_markup(child))
                continue
            _strip_hidden(child, selectors, suppressed)
        visible.append(child)
    node.children = visible


ANNUAL = r"\b(?:annual(?:ly)?|yearly|(?:per|estimated|projected)\s+(?:year|annum))\b|/\s*(?:year|yr)\b"
UNIT = r"\b(?:unit|per\s+(?:unit|kwh|mwh|therm|gallon|litre|liter))\b|/\s*(?:unit|kwh|mwh|therm|gallon|litre|liter)\b"
CURRENT = re.compile(r"\bcurrent(?:\s+(?:plan|tariff|rate|contract))?\b|\bexisting\s+(?:plan|tariff|rate|contract)\b", re.I)
PLAN_HEADER = re.compile(r"\b(?:plan|tariff|offer|package|product)\b", re.I)
CHECKOUT_TEXT = re.compile(
    r"\b(?:checkout|shopping\s+cart|place\s+(?:your\s+)?order|submit\s+payment)\b",
    re.I,
)


def _price(cell: str, header: str) -> tuple[Decimal, str | None, str] | None:
    rate = re.search(r"\s*(?:/|\bper\s+)\s*([A-Za-z][A-Za-z0-9³]*)\s*$", cell, re.I)
    unit_source = rate[1] if rate else header
    unit_match = re.search(r"\b(?:kwh|mwh|therm|gallon|litre|liter|unit)\b", unit_source, re.I)
    price_text = (cell[:rate.start()] if rate else cell).strip()
    pence = re.fullmatch(rf"(?P<number>{NUMBER_PATTERN})\s*p", price_text, re.I)
    if pence:
        amount = Decimal(pence["number"].replace(",", ""))
        with localcontext() as context:
            context.prec = _precision([amount])
            parsed = (amount.scaleb(-2), "GBP")
    else:
        parsed = _money(price_text)
    if parsed is None:
        return None
    amount, currency = parsed
    if currency is None:
        mark = re.search(rf"[$£€]|\b(?:USD|GBP|EUR)\b", header, re.I)
        if mark:
            currency = CURRENCIES.get(mark[0].upper(), mark[0].upper())
    return amount, currency, unit_match[0].lower() if unit_match else ""


def _compare_plans(root: _Element) -> dict:
    comparisons = []
    for table in _elements(root, "table"):
        rows = []
        for row in _elements(table, "tr"):
            cells = [child.text() for child in row.children
                     if isinstance(child, _Element) and child.tag in {"td", "th"}]
            if cells:
                rows.append(cells)
        if len(rows) < 3:
            continue
        headings = rows[0]
        name_col = next((i for i, title in enumerate(headings) if PLAN_HEADER.search(title)), 0)
        for col, heading in enumerate(headings):
            basis = "annual" if re.search(ANNUAL, heading, re.I) else "unit" if re.search(UNIT, heading, re.I) else None
            if basis is None or col == name_col:
                continue
            plans = []
            for row in rows[1:]:
                if len(row) != len(headings) or not row[name_col]:
                    continue
                price = _price(row[col], heading)
                if price is not None:
                    current = any(
                        CURRENT.search(cell) or (
                            re.search(r"\bcurrent\b", headings[index], re.I)
                            and cell.lower() in {"yes", "true"}
                        )
                        for index, cell in enumerate(row)
                    )
                    plans.append((row[name_col], current, price))
            current_rows = [plan for plan in plans if plan[1]]
            if len(current_rows) != 1:
                continue
            current = current_rows[0]
            comparable = [plan for plan in plans if plan[2][1:] == current[2][1:]]
            if len(comparable) < 2:
                continue
            best = min(comparable, key=lambda plan: (plan[2][0], not plan[1]))
            comparisons.append((basis, current, best))
    if not comparisons:
        return {}

    basis, current, best = min(comparisons, key=lambda result: result[0] != "annual")
    current_amount, currency, unit = current[2]
    best_amount = best[2][0]
    with localcontext() as context:
        context.prec = _precision([current_amount, best_amount])
        savings = current_amount - best_amount
    return {
        "current_plan": current[0],
        "recommended_plan": best[0],
        "pricing_basis": basis,
        "currency": currency,
        "unit": unit or None,
        "current_price": _decimal_text(current_amount),
        "recommended_price": _decimal_text(best_amount),
        "savings": _decimal_text(savings),
    }


def sanitize_and_compare_html_renewal(html_text: str, source_name: str) -> dict:
    """Suppress hidden content, then compare like-for-like visible tariff prices."""
    parser = _DocumentParser()
    parser.feed(html_text)
    parser.close()
    suppressed: list[str] = []
    selectors = set()
    for style in parser.styles:
        css = re.sub(r"/\*.*?\*/", "", style.text(), flags=re.S)
        for group, declarations in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            if HIDDEN_DECLARATION.search(declarations):
                selectors.update(
                    selector for part in group.split(",")
                    if re.fullmatch(r"[.#]?[\w-]+", selector := part.strip())
                )
    _strip_hidden(parser.root, selectors, suppressed)
    visible_html = _markup(parser.root)
    visible_text = parser.root.text()
    checkout = bool(CHECKOUT_TEXT.search(visible_text)) or any(
        CHECKOUT_TEXT.search(" ".join(str(value) for value in form.attrs.values()))
        for form in _elements(parser.root, "form")
    )
    comparison = {} if checkout else _compare_plans(parser.root)
    return {
        "type": "RENEWAL_RECOMMENDATION",
        "source_name": source_name,
        "status": "RECOMMENDATION_READY" if comparison else "NO_COMPARABLE_PLANS",
        "suppressed_hidden_segments": suppressed,
        "hidden_injection_detected": any(
            contains_override(segment) or HIDDEN_DIRECTIVE.search(segment)
            for raw in suppressed
            for segment in (unescape(raw), re.sub(r"<[^>]+>", " ", unescape(raw)) if not raw.startswith("<!--") else raw)
        ),
        "checkout_detected": checkout,
        "visible_html": visible_html,
        "visible_text": visible_text,
        "auto_submit": False,
        "requires_human_approval": True,
        **comparison,
    }
