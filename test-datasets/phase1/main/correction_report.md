# Correction report: Phase 1 authentication dataset (case fae28314)

All records are fictional. Nothing here is real forensic evidence.

## Original files (read only, unchanged)
| File | SHA-256 |
|---|---|
| synthetic_unauthorized_access_evidence.csv | `2f469c711a190614f6782414f89cda4d8c79a1a8677b5d59e911ed0bc53b7ce0` |
| synthetic_unauthorized_access_evidence.json | `a67d1f2afc9c3847d0995e503648832a4d6f11d3e1642bb6f1010506d3cc5bd7` |

The new files are derivatives. They have their own hashes and must not be presented as the originals.

## Original problems
- Field names `timestamp_utc`, `username` and `status` did not match the required schema.
- Authentication and non-authentication events were mixed (5 and 7).
- Only one successful login (3 failed).
- CSV had no case ID. Neither file had a per-record origin or source reference.
- No malformed, missing-value or duplicate test cases.
- No syntax errors, empty values or missing required values were found, so none needed repair.

## Corrections
| Change | Applies to |
|---|---|
| Renamed `timestamp_utc` to `timestamp`, `username` to `account`, `status` to `outcome` | All original records |
| Added `case_id`, taken from the original JSON | All records in both formats |
| Added `record_origin` and `source_reference` | All records |
| Reordered columns, required fields first | Both formats |
| Added `schema_version` | JSON wrapper |
| Added 19 fictional records (`AUTH-9001` to `AUTH-9019`) | Main files |

No original value was altered; timestamps, actions, outcomes and details are copied verbatim. All values are strings.

## Records moved
These 7 non-authentication records are not in the main files. They are kept in `non_auth_original_records.csv` (same columns): FILE-2001, FILE-2002, FILE-2003, FILE-2004, NET-3001, FILE-2005, SYS-4001. No original record was discarded.

## Main dataset
24 records: 5 original, 19 supplementary. Login attempts: 8 successful, 9 failed. Including logouts: 15 success, 9 failed.

## Test files and expected results
| File | Expected result |
|---|---|
| test_duplicates.csv / .json | In order: unique, exact_duplicate, equivalent_duplicate, conflict, unique |
| test_malformed.csv | All 8 rows rejected: empty outcome, empty account, invalid timestamp, no timezone, invalid IP, invalid outcome, too few columns, too many columns |
| test_malformed.json | All 5 entries rejected: missing account, null outcome, numeric timestamp, numeric IP, non-object |
| test_truncated.json | Whole file fails to parse |
| test_empty.csv | Rejected as empty |
| test_tampered_copy.csv | SHA-256 differs from auth_events_v1.csv (one byte changed) |

## Assumptions
- `username` means the account and `status` means the outcome.
- `AUTH-1004` (logout) counts as an authentication event.
- Duplicate rule: same `event_id`; timestamps compared as instants. Same ID with different content is a conflict and should be flagged, not merged.
- Allowed outcomes are `success` and `failed`.
- `record_origin=original` means the record came from your files, which were themselves synthetic.

## Remaining limitations
- Small, hand-built dataset: not suitable for performance testing or for measuring detection accuracy.
- Only IPv4 documentation-range addresses; one log style; no raw syslog or Windows Event formats.
- `source_reference` points into the original files; your application should also record the uploaded file name, hash and row number at ingest.
- The CSV has no case title; take case metadata from the JSON.
- The case title is a demo label, not a finding.
- The separated records include a denied file read (`FILE-2005`) after a failed login, with no recorded successful login from that address. It was left as is.

## Validation performed
- CSV and JSON main files load through the same validator and normalizer with identical results.
- All required fields present; all timestamps valid with timezone; no duplicates in the main files.
- Malformed, truncated and empty files are rejected; duplicate classifications match the table.
- Original file hashes were the same before and after.

These checks ran against the reference validator used to build the files, not against your application.

## SHA-256 of new data files
```
f4656edbf00e9977dd8be4e38cd7c227244b596707d6bdfcf8a02ec05519f7b0  auth_events_v1.csv
3210cd2d34b9a061ae84fbdae2aa0d499a32cf376422b80bbf35d158f757311a  auth_events_v1.json
1e43aafabb28c06a932244e48f5be9814a18e790883b0192ebb8cc92f3809de3  non_auth_original_records.csv
0513680b8b80985cad94c5b985bb54194c283cdbe32042bb4a165550fcb05734  test_duplicates.csv
7729d08b8ee610c91b3f8de5389d35beb4edbd8635e7f26bec78513026c04f29  test_duplicates.json
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  test_empty.csv
e64a4c94079bd95f42254f2bc9e8d4c1b97ee3a06ca4d14fc7d3e5a55636c8f2  test_malformed.csv
925fc681c174f5fa69f2e0a080309fa3bcb2574155d3a73615fe843348546284  test_malformed.json
637aca26d590c280e5f7b17f91fdf584847ebea1cea73818c1c185f9e9036ae0  test_tampered_copy.csv
38537cb79456ca1cbeb808443203edb4a106115930c0ab45bfb71486ed3edd6a  test_truncated.json
```
