"""
download_and_scan.py — Download a file from a URL, then scan it with Spectra Analyze.

Same submit/poll/classify flow as scripts/scan_artifact.py, with an added download step
up front. The downloaded file is saved to the current working directory
(overwriting any existing file with the same name) so the user keeps a local
copy for inspection.

Usage:
    python scripts/download_and_scan.py <url>

Exit codes:
    0 — Artifact is GOODWARE or UNKNOWN (GO!)
    1 — Artifact is MALICIOUS or SUSPICIOUS (NO GO!)
    2 — Script error (download error, API error, etc.)

Required .env variables:
    RL_BASE_URL  — e.g. https://your-spectra-analyze-instance
    RL_TOKEN     — API token (see docs/get_token.md for how to obtain one)
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

# --- Configuration ---
# Requires a .env file with RL_BASE_URL and RL_TOKEN set.
# See docs/get_token.md for how to obtain a token.
load_dotenv()
BASE_URL = os.environ["RL_BASE_URL"]
HEADERS  = {"Authorization": f"Token {os.environ['RL_TOKEN']}"}

# Dynamic analysis sandbox settings.
# Platform options: windows7, windows10, windows11, macos_11, linux
DYNAMIC_PLATFORM             = "windows10"
# How long (seconds) to let the sandbox run before stopping.
DYNAMIC_TIMEOUT              = 200
# Allow the sandbox VM to reach the internet during execution.
DYNAMIC_INTERNET_SIMULATION  = True

# How long to wait between status-poll attempts (seconds).
POLL_INTERVAL = 15

# Chunk size for streaming the download to disk.
DOWNLOAD_CHUNK_SIZE = 8 * 1024

# Directory (relative to cwd) where downloaded samples are saved.
# Created automatically if it does not exist.
DOWNLOAD_DIR = "downloaded_samples"


def download_file(url: str) -> tuple[str, str]:
    """Download the file at `url` into the samples directory.

    Returns (local_path, filename). Overwrites any existing file with the same name.
    """
    print(f"Downloading: {url}")

    response = requests.get(url, stream=True)
    response.raise_for_status()

    filename = _resolve_filename(url, response)
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    local_path = os.path.join(DOWNLOAD_DIR, filename)

    with open(local_path, "wb") as f:
        for chunk in response.iter_content(chunk_size=DOWNLOAD_CHUNK_SIZE):
            if chunk:
                f.write(chunk)

    size = os.path.getsize(local_path)
    print(f"  Saved to: {local_path}  ({size:,} bytes)")
    return local_path, filename


def _resolve_filename(url: str, response: requests.Response) -> str:
    """Prefer Content-Disposition filename, fall back to URL path, then a generic name."""
    content_disposition = response.headers.get("Content-Disposition", "")
    match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', content_disposition)
    if match:
        return os.path.basename(match.group(1).strip())

    url_name = os.path.basename(urlparse(url).path)
    if url_name:
        return url_name

    return "downloaded_file"


def submit_file(local_path: str, filename: str) -> str:
    """Submit the file for static + dynamic analysis. Returns the SHA1 hash."""
    print(f"\nSubmitting '{filename}' to Spectra Analyze...")

    # The analysis object triggers ReversingLabs Cloud Sandbox (dynamic analysis)
    # in addition to the default static analysis that runs on every submission.
    # https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/submissions/
    analysis_config = {
        "rl_dynamic_analysis": {
            "platform":             DYNAMIC_PLATFORM,
            "timeout":              DYNAMIC_TIMEOUT,
            "internet_simulation":  DYNAMIC_INTERNET_SIMULATION,
        }
    }

    with open(local_path, "rb") as f:
        response = requests.post(
            f"{BASE_URL}/api/submit/file/",
            headers=HEADERS,
            files={"file": (filename, f)},
            data={"analysis": json.dumps(analysis_config)},
        )
    response.raise_for_status()

    sha1 = response.json()["detail"]["sha1"]
    print(f"  Submitted. SHA1: {sha1}")
    return sha1


def poll_until_processed(sha1: str) -> None:
    """Block until Spectra Analyze reports the sample as processed (static analysis done)."""
    print(f"\nPolling for static analysis completion (checking every {POLL_INTERVAL}s)...")

    # https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/processing/
    while True:
        response = requests.post(
            f"{BASE_URL}/api/samples/status/",
            headers=HEADERS,
            json={"hash_values": [sha1]},
        )
        response.raise_for_status()

        status = response.json()["results"][0]["status"]
        if status == "processed":
            print("  Static analysis complete.")
            return

        print(f"  Status: {status} — waiting {POLL_INTERVAL}s...")
        time.sleep(POLL_INTERVAL)


def poll_until_dynamic_analysis_complete(sha1: str) -> None:
    """Block until the RL Cloud Sandbox (dynamic analysis) has finished running."""
    print(f"\nPolling for dynamic analysis completion (checking every {POLL_INTERVAL}s)...")

    # The Summary Report API exposes the rl_cloud_sandbox block, which includes a
    # "status" field that is "Processing" while the sandbox is still running, and
    # "Reanalyzing" when a previously-analyzed sample is being re-detonated. Both
    # are non-terminal — wait until it transitions to something else (e.g. "Done").
    # https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/report-summary-api/
    in_progress_statuses = {"Processing", "Reanalyzing"}
    while True:
        response = requests.post(
            f"{BASE_URL}/api/samples/v2/list/",
            headers=HEADERS,
            json={"hash_values": [sha1], "fields": ["rl_cloud_sandbox"]},
        )
        response.raise_for_status()

        sandbox = response.json()["results"][0].get("rl_cloud_sandbox", {})
        status  = sandbox.get("status", "Unknown")

        if status not in in_progress_statuses:
            print(f"  Dynamic analysis complete (status: {status}).")
            return

        print(f"  Sandbox status: {status} — waiting {POLL_INTERVAL}s...")
        time.sleep(POLL_INTERVAL)


def get_classification(sha1: str) -> tuple[str, int, str]:
    """Return (classification, risk_score, threat_name) for the sample."""

    # https://docs.reversinglabs.com/SpectraAnalyze/API%20Documentation/classification-status-api/
    response = requests.get(
        f"{BASE_URL}/api/samples/v3/{sha1}/classification/",
        headers=HEADERS,
    )
    response.raise_for_status()

    result         = response.json()
    classification = result.get("classification", "unknown").lower()
    risk_score     = result.get("riskscore", 0)
    threat_name    = result.get("classification_result", "N/A")
    return classification, risk_score, threat_name


def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: python scripts/download_and_scan.py <url>")
        sys.exit(2)

    url = sys.argv[1]

    try:
        # Step 1: Download the file locally (cwd, overwrite if it already exists)
        local_path, filename = download_file(url)

        # Step 2: Submit for static + dynamic analysis
        sha1 = submit_file(local_path, filename)
        print(f"  Traceability — SHA1: {sha1}")

        # Step 3: Wait for the sample to be registered and statically analyzed
        poll_until_processed(sha1)

        # Step 4: Wait for the dynamic sandbox detonation to finish
        poll_until_dynamic_analysis_complete(sha1)

        # Step 5: Retrieve the verdict
        classification, risk_score, threat_name = get_classification(sha1)

        print(f"\n--- Verdict ---")
        print(f"  Source URL:     {url}")
        print(f"  Local file:     {local_path}")
        print(f"  SHA1:           {sha1}")
        print(f"  Classification: {classification.upper()}")
        print(f"  Risk Score:     {risk_score}/10")
        print(f"  Threat Name:    {threat_name}")

        # Step 6: Gate — mirror the scan_artifact.py MALICIOUS/SUSPICIOUS → fail logic
        if classification in ("malicious", "suspicious"):
            print("\nNO GO!")
            sys.exit(1)
        else:
            print("\nGO!")
            sys.exit(0)

    except requests.HTTPError as exc:
        print(f"\nAPI error: {exc.response.status_code} — {exc.response.text}", file=sys.stderr)
        sys.exit(2)
    except requests.RequestException as exc:
        print(f"\nNetwork error: {exc}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
