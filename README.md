# PII Redaction Tool

## Overview

This submission implements a deterministic hybrid PII redaction pipeline in Python for the supplied 127-page Red Herring Prospectus.

The document contains explicit contact information such as names, email addresses, telephone numbers and physical addresses, as well as director/shareholder names and company/legal-entity names. The source also contains many ordinary dates and financial numbers, so the detector deliberately uses context rather than treating every number/date as sensitive.

## Approach

The redactor uses four layers:

1. **Regex detectors**
   - Email addresses
   - Indian telephone numbers
   - IPv4 addresses
   - SSNs
   - Credit-card numbers with a Luhn check
   - Dates of birth when introduced by context such as `Date of Birth`, `DOB`, or `born on`

2. **Contextual address detection**
   - Detects Indian postal PIN codes together with address/city/state context.
   - Redacts the address span without unnecessarily removing the surrounding paragraph.

3. **High-confidence entity dictionaries**
   - Full names and company/legal-entity names explicitly identified in the supplied document.
   - The lists are centralized at the top of `redact_pii.py`, so adding a new entity is straightforward.
   - Company names are intentionally treated as sensitive because the assignment explicitly requires them, even though company names are not universally classified as PII.

4. **Deterministic synthetic replacements**
   - Repeated occurrences of the same source value receive the same fake replacement.
   - Replacement values use synthetic names, `example.com` emails, synthetic Indian phone numbers, test IPv4 addresses, and example addresses.

## Why this approach

A pure NER model is not ideal for this particular document because the source is a prospectus with dense tables, repeated headers, legal terminology and noisy text extraction. A deterministic hybrid approach is easier to reproduce, audit and extend, and it avoids treating every capitalized phrase or date as PII.

## Output

The tool produces:

- `redacted_output.docx` — redacted document
- `redaction_log.json` — category counts and replacement mapping
- `evaluation_report.md` — evaluation methodology and results

## Run

```bash
pip install -r requirements.txt
python redact_pii.py input.docx redacted_output.docx --log redaction_log.json
```

## Tradeoffs

- **Names:** high-confidence names explicitly identified in the document are covered. This is more precise than blindly treating every capitalized phrase as a person's name, but it is less general than a trained NER model.
- **Company names:** legal-entity names and common aliases in the supplied document are covered. This can over-redact organizations that are not personal data, but the assignment explicitly asks for company names.
- **Addresses:** postal-code and context-based detection is intentionally conservative. It can miss unusual international addresses that do not contain recognizable location cues.
- **Phone numbers:** detection is tied to telephone/contact context to avoid mistaking financial figures, DINs or other numeric identifiers for phone numbers.
- **SSN, credit card, DOB and IP:** the detector supports them, but no high-confidence instances of these requested categories were found in the supplied document.

## Validation

The evaluation report uses a document-specific, manually reviewed high-confidence gold set rather than pretending the source document is a pre-labelled benchmark. The evaluation also checks that original detected PII values do not remain in the generated DOCX.

For details, see `evaluation_report.md`.
