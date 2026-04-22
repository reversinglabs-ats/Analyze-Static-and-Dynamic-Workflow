# Spectra Analyze — File Scan Sample Code

This repository provides sample Python scripts that demonstrate how to scan files with
[ReversingLabs Spectra Analyze](https://docs.reversinglabs.com/SpectraAnalyze/) and act on
the resulting verdict. Each script walks through the same four-step workflow — submit a
file, poll static analysis, poll dynamic (sandbox) analysis, and retrieve the
classification — so customers can read the code top-to-bottom, understand exactly what is
happening at each API call, and adapt it to their own pipelines. A sample GitHub Actions
workflow is included to show how the scripts plug into a CI/CD pipeline as a
MALICIOUS/SUSPICIOUS build gate.

> **Sample code notice:** This repository contains example code intended to demonstrate how to
> interact with the ReversingLabs Spectra Analyze REST API. It is provided for educational and
> evaluation purposes only. It is **not hardened for direct production deployment** — error
> handling, retry logic, secret management, and operational concerns are intentionally minimal
> to keep the code easy to read and adapt. Review and extend it to meet your own security and
> reliability requirements before using it in a production pipeline.

## Disclaimer of Warranty

This application is provided "as is" and "as available" without any warranties of any kind, either express or implied.

Reversing Labs make no representations or warranties of any kind, including but not limited to:

- The accuracy, completeness, or timeliness of the information submitted or received via this application;
- The functionality, availability, or performance of the application;
- The security, integrity, or confidentiality of submitted files or user data; or
- The fitness of this application for any particular purpose.

Use of this application is at your own risk. By using this application, you acknowledge that any data submitted to third-party services (e.g., ReversingLabs Spectra Analyze) may be subject to their own terms and conditions.

In no event shall the developer be liable for any direct, indirect, incidental, special, exemplary, or consequential damages arising out of or in any way connected with the use or misuse of this application.

---

## What This Demonstrates

This sample shows how to gate a CI/CD pipeline on a malware verdict from Spectra Analyze.
When a build produces an artifact (binary, installer, package, etc.), the pipeline submits
that file to Spectra Analyze, waits for both static and sandbox (dynamic) analysis to finish,
and then acts on the verdict:

- **GOODWARE / UNKNOWN** — the pipeline proceeds (exit 0)
- **MALICIOUS / SUSPICIOUS** — the pipeline is blocked (exit 1)

---

## Repository Contents

```
.
├── scripts/
│   ├── scan_artifact.py          # Submits a local file, polls for results, gates on verdict
│   └── download_and_scan.py      # Downloads a file from a URL first, then runs the same scan flow
├── downloaded_samples/           # Destination for files fetched by download_and_scan.py (contents gitignored)
├── examples/
│   └── github-actions/
│       └── scan.yml              # Sample GitHub Actions workflow — copy into your own repo
├── docs/
│   ├── api_workflow.md           # API reference — documents each endpoint used in the workflow
│   └── get_token.md              # How to obtain a Spectra Analyze API token
├── requirements.txt              # Python dependencies (requests, python-dotenv)
└── .env.example                  # Template for required environment variables
```

### File-by-file

**`scripts/scan_artifact.py`**
The core sample script. Pass it a local file path and it runs the full four-step workflow:
upload → poll static analysis → poll dynamic (sandbox) analysis → retrieve and act on the
verdict. See [Running the Script Locally](#running-the-script-locally) below.

**`scripts/download_and_scan.py`**
Same submit/poll/classify flow as `scripts/scan_artifact.py`, with a download step up front. Pass it
a URL and the script fetches the file into `downloaded_samples/`, submits it for static +
dynamic analysis, and gates on the resulting verdict. Useful when the artifact to scan lives
behind a URL (release page, internal artifact repo, etc.) rather than on the local disk.
See [Downloading and Scanning from a URL](#downloading-and-scanning-from-a-url) below.

**`downloaded_samples/`**
Destination directory for files fetched by `scripts/download_and_scan.py`. The directory is kept in
the repo (via its own `.gitignore`) but all files inside it are ignored, so downloaded
samples are never committed.

**`examples/github-actions/scan.yml`**
A **sample** GitHub Actions workflow that customers can copy into their own repository to
trigger the scan in CI. It downloads a named artifact from the GitHub Actions artifact store
and passes it to `scripts/scan_artifact.py`. This file is not a live workflow in this repo — it
lives under `examples/` so that it is clearly a template. See
[Using the GitHub Actions Workflow](#using-the-github-actions-workflow) below.

**`docs/api_workflow.md`**
A human-readable reference for the four API endpoints used in the workflow. Useful when
adapting the script to a different language or platform, or when debugging a specific step.

**`docs/get_token.md`**
Step-by-step instructions for obtaining an API token from Spectra Analyze, either via the
REST API or the admin GUI.

---

## Prerequisites

- A running Spectra Analyze instance (hardware/software appliance or cloud)
- A Spectra Analyze API token — see [docs/get_token.md](docs/get_token.md)
- Python 3.12 or newer
- A Spectra Intelligence subscription with RL Cloud Sandbox enabled (required for dynamic
  analysis; the `analysis` field in the upload request triggers it)

---

## Setup

1. **Clone the repository**

   ```bash
   git clone <repo-url>
   cd <repo-directory>
   ```

2. **Create a virtual environment and install dependencies**

   ```bash
   python -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

3. **Configure credentials**

   ```bash
   cp .env.example .env
   ```

   Edit `.env` and fill in both values:

   ```
   RL_BASE_URL=https://your-spectra-analyze-instance
   RL_TOKEN=your_token_here
   ```

   The `.env` file is listed in `.gitignore`. Never commit credentials to source control.
   See [docs/get_token.md](docs/get_token.md) for how to obtain a token.

---

## Running the Script Locally

```bash
python scripts/scan_artifact.py path/to/your/artifact.exe
```

The script prints status as it works through each step:

```
Artifact: path/to/your/artifact.exe  (1,234,567 bytes)

Submitting 'artifact.exe' to Spectra Analyze...
  Submitted. SHA1: 50bab6b6088e1c3c2f3acc531edc346534591df5
  Traceability — SHA1: 50bab6b6088e1c3c2f3acc531edc346534591df5

Polling for static analysis completion (checking every 15s)...
  Status: not_found — waiting 15s...
  Static analysis complete.

Polling for dynamic analysis completion (checking every 15s)...
  Sandbox status: Processing — waiting 15s...
  Dynamic analysis complete (status: Reported).

--- Verdict ---
  SHA1:           50bab6b6088e1c3c2f3acc531edc346534591df5
  Classification: GOODWARE
  Risk Score:     1/10
  Threat Name:    N/A

GO!
```

**Exit codes:**

| Code | Meaning |
|------|---------|
| `0` | GOODWARE or UNKNOWN — safe to proceed |
| `1` | MALICIOUS or SUSPICIOUS — block promotion |
| `2` | Script error (file not found, API error, network issue) |

**Configurable constants** (top of `scripts/scan_artifact.py`):

| Constant | Default | Description |
|----------|---------|-------------|
| `DYNAMIC_PLATFORM` | `windows10` | Sandbox OS (`windows7`, `windows10`, `windows11`, `macos_11`, `linux`) |
| `DYNAMIC_TIMEOUT` | `200` | Sandbox detonation time limit in seconds |
| `DYNAMIC_INTERNET_SIMULATION` | `True` | Allow the sandbox VM to reach the internet |
| `POLL_INTERVAL` | `15` | Seconds between status poll attempts |

---

## Downloading and Scanning from a URL

`scripts/download_and_scan.py` wraps the same workflow as `scripts/scan_artifact.py` but takes a URL instead
of a local path. It fetches the file over HTTP(S), saves it into `downloaded_samples/`, and
then runs submit → poll static → poll dynamic → verdict.

```bash
python scripts/download_and_scan.py https://example.com/path/to/installer.exe
```

Steps the script performs:

1. **Download** — streams the file from the URL into `downloaded_samples/`. The filename is
   taken from the `Content-Disposition` header when present, otherwise from the URL path.
   An existing file with the same name is overwritten so repeated runs stay deterministic.
2. **Submit** — uploads the file to `/api/submit/file/` with the dynamic-analysis block set,
   just like `scripts/scan_artifact.py`.
3. **Poll static analysis** — waits on `/api/samples/status/` until the sample is `processed`.
4. **Poll dynamic analysis** — waits on `/api/samples/v2/list/` (checking the
   `rl_cloud_sandbox.status` field) until the sandbox run is no longer `Processing` or
   `Reanalyzing`.
5. **Retrieve verdict** — reads `/api/samples/v3/{sha1}/classification/` and prints the
   classification, risk score, and threat name.
6. **Gate** — exits `0` for GOODWARE/UNKNOWN, `1` for MALICIOUS/SUSPICIOUS, `2` for any
   script or network error (matching `scripts/scan_artifact.py`).

The downloaded file is kept on disk so you can inspect it after the run. Everything inside
`downloaded_samples/` is gitignored, so samples are never accidentally committed.

Configurable constants (top of `scripts/download_and_scan.py`) are the same dynamic-analysis knobs
as `scripts/scan_artifact.py`, plus:

| Constant | Default | Description |
|----------|---------|-------------|
| `DOWNLOAD_DIR` | `downloaded_samples` | Directory (created if missing) where downloaded files are written |
| `DOWNLOAD_CHUNK_SIZE` | `8192` | Chunk size in bytes for streaming the download to disk |

---

## Using the GitHub Actions Workflow

The file at `examples/github-actions/scan.yml` is a **sample workflow** designed to integrate
into an existing CI pipeline that already builds and uploads an artifact using
[`actions/upload-artifact`](https://github.com/actions/upload-artifact).

### Installing the sample in your repository

GitHub only executes workflows that live in `.github/workflows/`. To use this sample:

1. Copy `examples/github-actions/scan.yml` into **your own repository** at
   `.github/workflows/scan.yml`.
2. Copy `scripts/scan_artifact.py` and `requirements.txt` alongside it (or adapt the "Scan artifact"
   step to fetch them from wherever you keep them).
3. Add the required secrets (below) in your repository settings.

### Required repository secrets

Add these in **Settings → Secrets and variables → Actions**:

| Secret | Value |
|--------|-------|
| `RL_BASE_URL` | Your Spectra Analyze instance URL, e.g. `https://your-instance` |
| `RL_TOKEN` | Your API token |

### Triggering manually (`workflow_dispatch`)

Once installed in your repo, the workflow can be triggered manually from the **Actions** tab:

1. Go to **Actions → Scan Artifact with Spectra Analyze → Run workflow**
2. Enter the **artifact name** — the name passed to `upload-artifact` in the workflow that
   produced the file
3. Optionally enter the **artifact path** — the relative path to the specific file within the
   artifact archive (leave blank if the archive contains a single file)

### Embedding in an existing pipeline

To run the scan automatically after a build, call this workflow from your build workflow using
`workflow_call`, or add the scan steps directly to your build job after the artifact upload.
The key requirement is that the file must be available on the runner before `scripts/scan_artifact.py`
is called.

A minimal example of calling from another workflow — this assumes you have copied the sample
into **your own repository** at `.github/workflows/scan.yml`:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Build artifact
        run: make release

      - name: Upload artifact for scanning
        uses: actions/upload-artifact@v4
        with:
          name: my-release-binary
          path: dist/my-app

  scan:
    needs: build
    uses: ./.github/workflows/scan.yml
    with:
      artifact_name: my-release-binary
    secrets: inherit
```

---

## API Reference

See [docs/api_workflow.md](docs/api_workflow.md) for a full description of each endpoint used
in the workflow, including request/response formats, status value tables, and links to the
official Spectra Analyze API documentation.

Full API docs: https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/

---

## Adapting This Sample

This code is intentionally straightforward. Common adaptations:

- **Different sandbox platform** — change `DYNAMIC_PLATFORM` in `scripts/scan_artifact.py`
- **Skip dynamic analysis** — remove the `analysis` field from the upload request and remove
  the `poll_until_dynamic_analysis_complete` call
- **Custom verdict handling** — modify the `if classification in (...)` block at the end of
  `main()` to match your pipeline's promotion rules
- **Different language** — use [docs/api_workflow.md](docs/api_workflow.md) as the spec and reimplement
  the four steps in any HTTP client

---

## License

MIT — see [LICENSE](LICENSE).
