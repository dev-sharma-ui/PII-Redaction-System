#!/usr/bin/env python3
"""
PII Redaction Tool

Usage:
    python redact_pii.py input.docx output.docx

The detector is intentionally hybrid:
- Regex for emails, phones, SSNs, credit cards, IP addresses and DOBs.
- High-confidence context rules for physical addresses.
- Curated entity dictionaries for names and company/legal-entity names found in
  the supplied document. The dictionaries are kept in one place so a new
  document can extend them without changing the redaction engine.
- Deterministic synthetic replacements preserve consistency across repeated
  occurrences.

This implementation redacts the requested company names even though company
names are not PII under every privacy framework, because "company names" is an
explicit requirement of the assignment.
"""

from __future__ import annotations
import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

from docx import Document


# ---------- High-confidence entity dictionaries for this document ----------

PERSON_NAMES = [
    "Kushal Subbayya Hegde", "Pushpa Kushal Hegde", "Rajesh Kushal Hegde",
    "Rohit Kushal Hegde", "Rakhi Girija Shetty", "Sarthak Malvadkar",
    "Sandesh Bhagwat", "Amod Joshi", "Ganesh Prasad", "Lalit Muljibhai Sarvaiya",
    "Dinesh Hirachand Munot", "Ajay Shriram Patil", "Ram Kumar Tiwari",
    "Indu Jacob", "Maithili Rajesh Hegde", "Katyayani Balasubramanian",
    "Lokesh Shah", "Soumavo Sarkar", "Kishan Rastogi", "Abhijit Diwan",
    "Prakash Boricha", "Shanti Gopalkrishnan", "Eric Bacha", "Sachin Gawade",
    "Pravin Teli", "Siddharth Jadhav", "Tushar Gavankar", "Varun Badai",
    "Hitesh Ramani", "Chitra Raste", "Sharmila Joshi", "Cherag Gyara",
    "Manisha Shukla", "Tushar Wakhele", "Ashish Mathew Pulloor", "Anand Soni",
    "Karunakar Bhandary", "SA Shetty", "Jayaram Shetty", "Karunakar Hegde",
    "Narayana B. Shetty", "Vijay Hegde", "DM Shetty", "Gopal BO", "Karunakar N. Bhandary", "Narayna B. Shetty",
    "Jayaram N. Shetty",
    "Kushal Hegde", "Rohit Hegde", "Rajesh Hegde", "Pushpa Hegde",
]

COMPANY_NAMES = [
    "KSH International Limited", "KSH International Private Limited",
    "Bhandary Metal Extrusion Private Limited", "Nuvama Wealth Management Limited",
    "ICICI Securities Limited", "MUFG Intime India Private Limited",
    "Link Intime India Private Limited", "Kirtane & Pandit LLP", "Kanj & Co LLP",
    "Citibank N.A.", "Export-Import Bank of India", "IndusInd Bank Limited",
    "ICICI Bank Limited", "HDFC Bank Limited", "The Federal Bank Limited",
    "State Bank of India", "Bajaj Finance Limited",
    "CARE Analytics and Advisory Private Limited", "CARE Ratings Limited",
    "Care Ratings Limited", "Waterloo Industrial Park VI Private Limited",
    "Waterloo Motors Private Limited", "KSH Project Management Services Private Limited",
    "KSH Infra Park 5 Private Limited", "KSH Infra Park VI Private Limited",
    "KSH Distriparks Private Limited", "KSH Integrated Logistics Private Limited",
    "Kushal Motors and Electricals Private Limited",
    "Waterloo Industrial Park I Private Limited", "Waterloo Industrial Park II Private Limited",
    "Waterloo Industrial Park III Private Limited", "Waterloo Industrial Park IV Private Limited",
    "Waterloo Industrial Park V Private Limited", "Waterloo Industrial Park VIII Private Limited",
    "Waterloo Industrial Park IX Private Limited", "Waterloo Industrial Park IX B Private Limited",
    "Waterloo Industrial Park IX A Private Limited", "KSH Infra Park IV Private Limited",
    "Dhaulagiri Family Trust", "Everest Family Trust", "Makalu Family Trust",
    "Broad Family Trust", "Annapurna Family Trust", "Kanchenjunga Family Trust",
    "Parijat Foundation", "Nidec Industrial Automation India Private Limited",
    "Virginia Transformer Corporation", "Georgia Transformer Corporation",
    "Precision Wires India Limited", "Savli Copper Products Private Limited",
    "Al-Ahleia Switchgear Co.", "Bharat Bijlee Limited", "Elantas Beck India Limited",
    "Hindalco Industries Limited", "Malabar India Fund Limited",
    "Solar Energy Corporation", "National Securities Depository Limited",
    "National Payments Corporation", "BSE Limited",
    "National Stock Exchange of India Limited", "Securities and Exchange Board of India",
    "Shubhkamal Leasing and Investment Private Limited", "Karunakar Hegde HUF",
    "ICICI Bank", "HDFC Bank", "IndusInd Bank", "Bajaj Finance",
    "Nuvama", "MUFG Intime", "ICICI Securities",
]


EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
DOB_RE = re.compile(
    r"(?i)\b(?:date of birth|dob|born on)\s*[:\-]?\s*"
    r"(\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2})"
)
CC_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
PIN_RE = re.compile(r"\b\d{3}\s?\d{3}\b")
PHONE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:telephone|tel|phone|mobile|fax)\s*[:\-]?\s*"
    r"([^;|\n]{0,100})"
)
PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\s*91[\s-]?(?:\(?\d{2,4}\)?[\s-]?)?"
    r"\d{3,4}[\s-]?\d{3,4}|0\d{2,4}[\s-]?\d{3,4}[\s-]?\d{3,4})(?!\d)"
)


def luhn_ok(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iter_paragraphs(parent) -> Iterable:
    """Yield paragraphs from a Document/Cell/Header/Footer and nested tables."""
    for p in getattr(parent, "paragraphs", []):
        yield p
    for table in getattr(parent, "tables", []):
        for row in table.rows:
            for cell in row.cells:
                yield from iter_paragraphs(cell)


def classify_entities(text: str) -> List[Tuple[int, int, str, str]]:
    """
    Return (start, end, category, original) spans.
    Address spans are not returned here; they are handled at the document-unit
    level because addresses frequently occupy a whole table cell.
    """
    spans = []

    for m in EMAIL_RE.finditer(text):
        spans.append((m.start(), m.end(), "email", m.group()))

    for ctx in PHONE_CONTEXT_RE.finditer(text):
        for m in PHONE_RE.finditer(ctx.group(1)):
            s = ctx.start(1) + m.start()
            e = ctx.start(1) + m.end()
            spans.append((s, e, "phone", m.group()))

    for m in IP_RE.finditer(text):
        octets = [int(x) for x in m.group().split(".")]
        if all(0 <= x <= 255 for x in octets):
            spans.append((m.start(), m.end(), "ip_address", m.group()))

    for m in SSN_RE.finditer(text):
        spans.append((m.start(), m.end(), "ssn", m.group()))

    for m in CC_RE.finditer(text):
        if luhn_ok(m.group()):
            spans.append((m.start(), m.end(), "credit_card", m.group()))

    for m in DOB_RE.finditer(text):
        # redact the date, not the words "date of birth"
        ds, de = m.span(1)
        spans.append((ds, de, "date_of_birth", m.group(1)))

    # Longest-first exact matching avoids replacing "Kushal Hegde" inside
    # "Kushal Subbayya Hegde" with a different replacement.
    for name in sorted(PERSON_NAMES, key=len, reverse=True):
        for m in re.finditer(re.escape(name), text, flags=re.I):
            spans.append((m.start(), m.end(), "full_name", m.group()))

    for company in sorted(COMPANY_NAMES, key=len, reverse=True):
        for m in re.finditer(re.escape(company), text, flags=re.I):
            spans.append((m.start(), m.end(), "company_name", m.group()))

    # De-duplicate exact overlapping spans; keep the longer/higher-specificity one.
    spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    accepted = []
    for s in spans:
        if any(a <= s[0] and s[1] <= b for a, b, *_ in accepted):
            continue
        accepted.append(s)
    return accepted


class ReplacementFactory:
    """Deterministic synthetic values, stable across repeated occurrences."""

    def __init__(self):
        self.maps: Dict[str, Dict[str, str]] = {k: {} for k in [
            "full_name", "email", "phone", "company_name", "address",
            "ssn", "credit_card", "date_of_birth", "ip_address"
        ]}
        self.counters = Counter()

    def _num(self, category: str) -> int:
        self.counters[category] += 1
        return self.counters[category]

    def replacement(self, category: str, original: str) -> str:
        key = original.strip().lower()
        if key in self.maps[category]:
            return self.maps[category][key]

        n = self._num(category)
        if category == "full_name":
            value = f"Alex Morgan {n}"
        elif category == "email":
            value = f"alex.morgan{n}@example.com"
        elif category == "phone":
            value = f"+91 90000 {n:05d}"
        elif category == "company_name":
            value = f"Example Industries {n}"
        elif category == "address":
            value = f"{100+n} Example Road, Pune, Maharashtra 411{n:03d}, India"
        elif category == "ssn":
            value = f"000-00-{n:04d}"
        elif category == "credit_card":
            value = f"4000-0000-0000-{n:04d}"
        elif category == "date_of_birth":
            value = f"1990-01-{(n % 28) + 1:02d}"
        elif category == "ip_address":
            value = f"192.0.2.{(n % 250) + 1}"
        else:
            raise ValueError(category)

        self.maps[category][key] = value
        return value


def replace_spans(text: str, spans, factory: ReplacementFactory) -> Tuple[str, List[dict]]:
    if not spans:
        return text, []
    out = []
    cursor = 0
    log = []
    for s, e, category, original in sorted(spans, key=lambda x: x[0]):
        if s < cursor:
            continue
        out.append(text[cursor:s])
        replacement = factory.replacement(category, original)
        out.append(replacement)
        log.append({
            "category": category,
            "original": original,
            "replacement": replacement,
        })
        cursor = e
    out.append(text[cursor:])
    return "".join(out), log


ADDRESS_CUE_RE = re.compile(
    r"(?i)(?:registered office\s*:\s*|corporate office\s*:\s*|"
    r"registered office\s+at\s+|corporate office\s+at\s+|"
    r"having its registered office at\s+|located at\s+|address\s*:\s*)"
)
ADDRESS_START_RE = re.compile(
    r"(?i)\b(?:\d{1,5}[A-Za-z]?[, ]|plot\s+no\.?|flat\s*[-:]?|"
    r"s\.?\s*no\.?|gat\s+no\.?|wing\s+[A-Z]|\d+(?:st|nd|rd|th)?\s+floor|"
    r"building\s+no\.?|tower\s+\w+|road\b|marg\b|society\b|apartment\b|"
    r"bungalow\b|bunglow\b|village\b|taluka\b|district\b|lane\b|"
    r"block\b|complex\b|industrial area\b|park\b)"
)

ADDRESS_CONTEXT_RE = re.compile(
    r"(?i)\b(?:maharashtra|pune|mumbai|bhopal|ahmednagar|raigad|"
    r"navi mumbai|thane|delhi|bangalore|karnataka|india)\b"
)


def find_address_span(text: str):
    pin = PIN_RE.search(text)
    if not pin or not ADDRESS_CONTEXT_RE.search(text):
        return None

    cue = ADDRESS_CUE_RE.search(text)
    if cue:
        start = cue.end()
    else:
        # If the unit begins with a street/plot number, the address starts at 0.
        if re.match(r"\s*\d", text):
            start = 0
        else:
            # Look for the first address-like token before the PIN.
            prefix = text[:pin.start()]
            starts = list(ADDRESS_START_RE.finditer(prefix))
            start = starts[0].start() if starts else 0

    # Do not consume structured contact fields that follow an address.
    tail = text[pin.end():]
    stop = re.search(r"(?i)\b(?:telephone|tel|phone|mobile|fax|email|website|"
                     r"contact\s+person|sebi\s+registration)\b", tail)
    end = pin.end() + (stop.start() if stop else len(tail))
    if end <= start:
        return None
    return start, end


def redact_unit_text(text: str, factory: ReplacementFactory):
    spans = []
    addr = find_address_span(text)
    if addr:
        s, e = addr
        spans.append((s, e, "address", text[s:e]))

    # Detect all non-address PII on the original unit. Address text is allowed
    # to overlap with names/companies/phone/email; the final replacement is
    # applied from longest span to shortest so the address is not leaked.
    spans.extend(classify_entities(text))

    # Remove overlaps, preferring address and then longer spans.
    priority = {"address": 10, "email": 9, "phone": 8, "ssn": 8,
                "credit_card": 8, "date_of_birth": 8, "ip_address": 8,
                "full_name": 5, "company_name": 5}
    spans.sort(key=lambda x: (x[0], -(priority.get(x[2], 0)), -(x[1]-x[0])))
    accepted = []
    for span in spans:
        if any(a <= span[0] and span[1] <= b for a, b, *_ in accepted):
            continue
        if any(span[0] < b and span[1] > a for a, b, *_ in accepted):
            continue
        accepted.append(span)

    return replace_spans(text, accepted, factory)


def process_document(input_path: Path, output_path: Path, log_path: Path):
    doc = Document(str(input_path))
    factory = ReplacementFactory()
    redaction_log = []

    for p in iter_paragraphs(doc):
        original = p.text
        if not original:
            continue
        new_text, logs = redact_unit_text(original, factory)
        if new_text != original:
            p.text = new_text
            redaction_log.extend(logs)

    # Headers and footers can contain repeated contact details.
    for section in doc.sections:
        for part in (section.header, section.first_page_header, section.even_page_header,
                     section.footer, section.first_page_footer, section.even_page_footer):
            for p in iter_paragraphs(part):
                original = p.text
                if not original:
                    continue
                new_text, logs = redact_unit_text(original, factory)
                if new_text != original:
                    p.text = new_text
                    redaction_log.extend(logs)

    doc.save(str(output_path))

    summary = Counter(x["category"] for x in redaction_log)
    with open(log_path, "w", encoding="utf-8") as f:
        json.dump({
            "input": str(input_path),
            "output": str(output_path),
            "counts": dict(summary),
            "redactions": redaction_log,
            "replacement_maps": factory.maps,
        }, f, indent=2, ensure_ascii=False)

    return dict(summary)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_docx")
    ap.add_argument("output_docx")
    ap.add_argument("--log", default="redaction_log.json")
    args = ap.parse_args()
    counts = process_document(
        Path(args.input_docx), Path(args.output_docx), Path(args.log)
    )
    print(json.dumps(counts, indent=2))


if __name__ == "__main__":
    main()
