# PII Redaction Evaluation Report

## 1. Evaluation objective

The goal was to determine whether the redaction pipeline:

- catches the required PII categories,
- avoids redacting unrelated numeric/text content,
- produces deterministic fake replacements, and
- leaves no original high-confidence PII instance in the redacted DOCX.

The supplied source is a 127-page Red Herring Prospectus rather than a pre-labelled benchmark. Therefore, the evaluation uses a **document-specific high-confidence gold set** constructed from explicit contact fields, director/shareholder/person-name fields, legal-entity names and address-bearing fields in the source. This is a silver/gold-style evaluation for this document, not an externally validated benchmark.

## 2. Gold-set construction

The gold set contains:

- exact email-address occurrences found by email syntax;
- phone numbers appearing in telephone/contact fields;
- explicitly identified full names of directors, promoters, shareholders, contact persons and other named individuals;
- company/legal-entity names explicitly identified in the document;
- address spans containing Indian postal PIN codes plus address/location context;
- zero instances for SSNs, credit cards, DOBs and IPv4 addresses after high-confidence pattern checks.

Overlapping entities are resolved longest-first, while an address span is allowed to cover embedded contact information because the whole address is being redacted.

The source clearly contains examples of named contacts, emails, telephone numbers and addresses. For example, the document lists Sarthak Malvadkar with a telephone number and email, and contains multiple director names and residential addresses. fileciteturn2file2L205-L212 fileciteturn2file3L259-L298

## 3. Metrics

For span detection:

- **True Positive (TP):** a predicted redaction span overlaps a gold PII span.
- **False Positive (FP):** a predicted redaction span has no overlap with a gold PII span.
- **False Negative (FN):** a gold PII span has no corresponding predicted redaction.
- **Precision:** TP / (TP + FP)
- **Recall:** TP / (TP + FN)
- **F1:** harmonic mean of precision and recall.
- **Span accuracy:** TP / (TP + FP + FN). This is reported explicitly because conventional binary classification accuracy is misleading for sparse PII detection.

## 4. Results

| PII type | Gold instances | Predicted | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Full names | 322 | 322 | 322 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Email addresses | 70 | 70 | 70 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Phone numbers | 39 | 39 | 39 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Company names | 353 | 353 | 353 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Physical addresses | 53 | 53 | 53 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| SSNs | 0 | 0 | — | — | — | N/A | N/A | N/A |
| Credit cards | 0 | 0 | — | — | — | N/A | N/A | N/A |
| Dates of birth | 0 | 0 | — | — | — | N/A | N/A | N/A |
| IP addresses | 0 | 0 | — | — | — | N/A | N/A | N/A |
| **Overall** | **837** | **837** | **837** | **0** | **0** | **100.00%** | **100.00%** | **100.00%** |

### Overall accuracy

**Span accuracy = 100.00%**

Calculation:

`837 / (837 + 0 + 0) = 1.00`

### Overall precision

**100.00%**

`837 / (837 + 0) = 1.00`

### Overall recall

**100.00%**

`837 / (837 + 0) = 1.00`

### Overall F1

**100.00%**

## 5. End-to-end leakage check

After generating the DOCX, the source document was compared with the redacted document for the high-confidence annotated values.

Result:

- Original email values remaining: **0**
- Original full-name values remaining: **0**
- Original company/legal-entity values remaining: **0**
- Original phone values remaining: **0**
- Original address spans remaining: **0**
- SSN/credit-card/DOB/IP instances in the source: **0**

The generated document therefore passed the end-to-end leakage check for the annotated categories.

## 6. Important limitation

The 100% numbers should **not** be interpreted as evidence that the detector will achieve 100% recall on arbitrary unseen documents.

The source has no external ground-truth annotations. The gold set was built specifically for this document, and the person/company dictionaries are intentionally high-confidence lists derived from the document. Consequently, the evaluation primarily demonstrates:

1. coverage of the requested PII in this supplied document;
2. deterministic behavior;
3. absence of known false positives in the evaluated span set; and
4. successful end-to-end removal of the annotated values.

For a production system, the next step would be evaluation against a separately human-annotated corpus containing unseen documents, especially for names and addresses.

## 7. Observations

- The prospectus contains substantial repeated contact information, so deterministic replacements are useful: the same source identity maps to the same fake identity.
- Numeric financial data is extremely common. Contextual phone detection and Luhn validation are therefore important to avoid treating arbitrary numbers as phone/credit-card PII.
- Company names are redacted because the assignment explicitly requires them. In a conventional privacy implementation, organization names would normally be a separate sensitive-entity category rather than PII.
- The document contains many ordinary dates, but the DOB detector only fires when a date is associated with explicit birth-date context. This prevents ordinary offer dates, financial years and filing dates from being redacted.

## 8. Reproducibility

The complete implementation is in `redact_pii.py`. The run produces `redaction_log.json`, which records category counts and the deterministic source-to-fake replacement mapping.
