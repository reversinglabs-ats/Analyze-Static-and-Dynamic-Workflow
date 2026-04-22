# How `scan.yml` Works

A walkthrough of the sample GitHub Actions workflow in this directory, top to bottom.

## The trigger

```yaml
on:
  workflow_dispatch:
    inputs:
      artifact_name: ...
      artifact_path: ...
```

`workflow_dispatch` means the workflow only runs when someone clicks **Run workflow** in the Actions tab (or calls it from another workflow). It does not run on every push or PR. The two `inputs` become text boxes on the "Run workflow" dialog — the operator types in which artifact to pull and, optionally, which file inside it.

## The job and runner

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 30
```

GitHub spins up a fresh Ubuntu VM ("runner"). Everything below happens on that VM. `timeout-minutes: 30` kills the job if it hangs — important because dynamic analysis can take a while, and you don't want a stuck sandbox burning Actions minutes forever.

## The steps

Each step runs in order on the same runner, sharing the filesystem.

### 1. Check out repository
```yaml
uses: actions/checkout@v4
```
Clones *this* repository onto the runner so that `scripts/scan_artifact.py` and `requirements.txt` are available at the paths used later. Without this step the runner is empty.

### 2. Set up Python
```yaml
uses: actions/setup-python@v5
with:
  python-version: "3.12"
```
Installs Python 3.12 and puts it on `PATH`. Ubuntu runners come with *a* Python, but pinning the version keeps behavior reproducible.

### 3. Install dependencies
```yaml
run: pip install -r requirements.txt
```
Installs `requests` and `python-dotenv` — the libraries `scripts/scan_artifact.py` imports.

### 4. Download artifact
```yaml
uses: actions/download-artifact@v4
with:
  name: ${{ inputs.artifact_name }}
  path: downloaded-artifact/
```
This is the link between the build pipeline and the scan. An earlier workflow (a build job, typically in the same repo) produced a file and published it with `actions/upload-artifact`, giving it a name. This step fetches the artifact with that name out of GitHub's artifact store and extracts it into `downloaded-artifact/` on the runner.

`${{ inputs.artifact_name }}` is a template expression — GitHub substitutes the value the user typed into the "Run workflow" dialog before the step executes.

### 5. Scan artifact
This is the step that actually does the work:

```yaml
env:
  RL_BASE_URL: ${{ secrets.RL_BASE_URL }}
  RL_TOKEN: ${{ secrets.RL_TOKEN }}
  ARTIFACT_FILE: ${{ inputs.artifact_path }}
run: |
  if [ -n "$ARTIFACT_FILE" ]; then
    python scripts/scan_artifact.py "downloaded-artifact/$ARTIFACT_FILE"
  else
    FILE=$(find downloaded-artifact/ -type f | head -n 1)
    python scripts/scan_artifact.py "$FILE"
  fi
```

**The `env:` block** sets three environment variables for the shell that runs the `run:` script:

- `RL_BASE_URL` and `RL_TOKEN` come from **repository secrets** (configured at Settings → Secrets and variables → Actions). GitHub injects the values at runtime and masks them in logs. `scripts/scan_artifact.py` reads them via `os.environ[...]` exactly like it would read a local `.env` file — `python-dotenv`'s `load_dotenv()` is a no-op here because it doesn't overwrite variables that are already set in the environment.
- `ARTIFACT_FILE` carries the user's optional `artifact_path` input into the shell.

**Why pass the input as an env var instead of inline?** If we wrote `python scripts/scan_artifact.py "downloaded-artifact/${{ inputs.artifact_path }}"`, GitHub would do string substitution *before* the shell parsed the command, so a malicious input like `"; rm -rf /"` would become shell code. Passing it as an env var and referencing `"$ARTIFACT_FILE"` is the standard mitigation — the shell treats the value as data, not code.

**The script logic** handles two cases:
- If the user specified a path inside the archive, use it directly.
- If they left it blank (common case: the archive contains exactly one file), `find` the single file and pass that.

### 6. The implicit gate

There's no explicit "fail the job" step — it's implicit in the exit code. `scripts/scan_artifact.py` exits:
- `0` when the verdict is GOODWARE or UNKNOWN (GO)
- `1` when MALICIOUS or SUSPICIOUS (NO GO)
- `2` on errors (API failure, file missing)

GitHub Actions fails any step whose command exits non-zero, which fails the job, which fails the workflow. If another workflow called this one via `workflow_call`, its `needs: scan` downstream jobs will skip. That's the whole gating mechanism — no extra YAML required.

## The overall flow

```
Operator clicks Run workflow
        ↓
GitHub spawns Ubuntu runner
        ↓
Checkout repo → install Python → install deps
        ↓
Download the named artifact from GitHub's artifact store
        ↓
scripts/scan_artifact.py:
  submit file → poll static → poll dynamic → get verdict
        ↓
exit 0 / 1 / 2
        ↓
Job succeeds or fails; downstream jobs gated accordingly
```

## How customers typically wire it in

The usual pattern is a two-workflow setup in the customer's repo:

1. **Build workflow** produces a binary and uploads it with `actions/upload-artifact` under a known name.
2. **Scan workflow** (this sample) either runs on `workflow_dispatch` for ad-hoc scans, or is invoked via `workflow_call` from the build workflow so every build is gated automatically (see the `workflow_call` example in the main README).
