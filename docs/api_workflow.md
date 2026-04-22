# Spectra Analyze API Reference — File Scan Workflow

This document covers the API endpoints used to submit a file to Spectra Analyze,
wait for analysis to complete, and act on the verdict.

Full API documentation: https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/

---

## Workflow Overview

```
1. Upload the file to Spectra Analyze
2. Poll until static analysis is complete
3. Poll until dynamic (sandbox) analysis is complete
4. Retrieve the verdict and act on it
```

---

## Step 1 — Upload the File

**Endpoint:** `POST /api/submit/file/`
**Docs:** https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/submissions/

Submits the file to the local Spectra Analyze appliance. Including the `analysis` field
triggers RL Cloud Sandbox dynamic analysis in addition to the static analysis that runs
on every submission.

**Request**

```
POST /api/submit/file/
Authorization: Token <token>
Content-Type: multipart/form-data

file     = <binary file content>
analysis = {"rl_dynamic_analysis": {"platform": "windows10", "timeout": 200, "internet_simulation": true}}
```

The `analysis` field is a JSON-encoded string. Platform options for `rl_dynamic_analysis`:
`windows7`, `windows10`, `windows11`, `macos_11`, `linux`.

**Response**

```json
{
  "detail": {
    "sha1": "50bab6b6088e1c3c2f3acc531edc346534591df5"
  }
}
```

Save `detail.sha1` — it is used in every subsequent step to identify the file.

---

## Step 2 — Poll Until Static Analysis is Complete

**Endpoint:** `POST /api/samples/status/`
**Docs:** https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/processing/

Checks whether the appliance has finished statically analyzing the file. Poll this
endpoint every 15 seconds until the status is `processed` before moving to Step 3.

**Request**

```json
POST /api/samples/status/
Authorization: Token <token>

{
  "hash_values": ["50bab6b6088e1c3c2f3acc531edc346534591df5"]
}
```

**Response**

```json
{
  "results": [
    {
      "hash_value": "50bab6b6088e1c3c2f3acc531edc346534591df5",
      "status": "processed"
    }
  ]
}
```

| `status` | Meaning |
|---|---|
| `processed` | Static analysis complete — proceed to Step 3 |
| `not_found` | File is queued but not yet registered — keep polling |

---

## Step 3 — Poll Until Dynamic Analysis is Complete

**Endpoint:** `POST /api/samples/v2/list/`
**Docs:** https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/report-summary-api/

Checks the status of the RL Cloud Sandbox detonation. Poll every 15 seconds until
`rl_cloud_sandbox.status` is no longer `Processing`.

**Request**

```json
POST /api/samples/v2/list/
Authorization: Token <token>

{
  "hash_values": ["50bab6b6088e1c3c2f3acc531edc346534591df5"],
  "fields": ["rl_cloud_sandbox"]
}
```

The `fields` parameter limits the response to only the sandbox block, keeping the
payload small during polling.

**Response while running**

```json
{
  "results": [
    {
      "sha1": "50bab6b6088e1c3c2f3acc531edc346534591df5",
      "rl_cloud_sandbox": { "status": "Processing" }
    }
  ]
}
```

**Response when complete**

```json
{
  "results": [
    {
      "sha1": "50bab6b6088e1c3c2f3acc531edc346534591df5",
      "rl_cloud_sandbox": { "status": "Reported" }
    }
  ]
}
```

Any status other than `Processing` is terminal. Common terminal values: `Reported`,
`Reanalyzing`, `Error`, `Timeout`.

---

## Step 4 — Retrieve the Verdict and Act

**Endpoint:** `GET /api/samples/v3/{sha1}/classification/`
**Docs:** https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/classification-status-api/

Returns the final classification for the file after both static and dynamic analysis
are complete.

**Request**

```
GET /api/samples/v3/{sha1}/classification/
Authorization: Token <token>
```

**Response**

```json
{
  "sha1": "50bab6b6088e1c3c2f3acc531edc346534591df5",
  "classification": "GOODWARE",
  "riskscore": 1,
  "classification_result": "N/A"
}
```

| Field | Values | Description |
|---|---|---|
| `classification` | `MALICIOUS`, `SUSPICIOUS`, `GOODWARE`, `UNKNOWN` | Overall verdict |
| `riskscore` | `0`–`10` | Severity score (10 = highest risk) |
| `classification_result` | threat family name or `N/A` | Specific threat detected, if any |

**Recommended action:**

| `classification` | Action |
|---|---|
| `GOODWARE` or `UNKNOWN` | Proceed — promote the artifact |
| `MALICIOUS` or `SUSPICIOUS` | Block — do not promote the artifact |

---

## Authentication

All requests require a token in the `Authorization` header:

```
Authorization: Token <your_token>
```

For instructions on obtaining a token, see [get_token.md](get_token.md).
