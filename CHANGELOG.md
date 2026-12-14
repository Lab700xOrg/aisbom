# Changelog

## 1.9.0 — 2026-12-13

> **Update if you scan pickles from sources you don't trust.** 1.8.1 and earlier miss several ways a pickle can import and run code on load: the `INST` opcode, Python 2 names, strings pushed by older opcodes, protocol 4 dotted names, module namespaces, `getattr`, `functools.partial`, names computed at load time, and payloads in a later compressed stream or behind a damaged checksum. Each was rated MEDIUM or LOW with exit `0`, most of them with or without `--strict`. **Files that passed before can now be CRITICAL.** Details are under Security.
>
> **SPDX 3.0 output now contacts PyPI by default**, as CycloneDX and SPDX 2.3 output already do. For each exact `requirements.txt` pin, the package name and version are requested from `pypi.org` to read its declared license. `--offline` turns this off.
>
> **`aisbom diff` now exits `1` when either file is not a CycloneDX SBOM.** **A pipeline that diffs an SPDX file, a VEX document or other JSON today will start failing.** A file without components was read as an SBOM with none, so as the new file it could report every component as removed and pass with nothing compared.

### New

- **SPDX 3.0 output carries declared licenses.** A dependency's license is what PyPI declares for its exact pin, and a model's is what its own file declares. Only valid SPDX expressions are carried, as `simplelicensing_LicenseExpression` elements linked by `hasDeclaredLicense`. SPDX 2.3 output is unchanged.

- **The GitHub Action shows its results in the job summary when it can't post the PR comment.** Fork PRs get a read-only token from GitHub, so the comment fails there and the results were visible only in the log. They now appear on the run page, for any comment that fails to post. On a public repository that page is public. Exit codes are unchanged.

### Changed

- **Raw tensor files under a PyTorch extension are rated `MEDIUM (Unidentified Binary)`, not `CRITICAL (Legacy Binary)`.** This covers a `.pt`, `.pth` or `.bin` in no recognised format that no pickle loader could read far enough to import anything. **A scan whose only CRITICAL findings were such files now exits `0` instead of `2`**, with or without `--strict`. Failing to parse as a pickle is not enough: a file that imports something and then breaks is still CRITICAL, and so are archives, compressed data, NumPy and HDF5 files and executables under these extensions. These components no longer carry `aisbom:format = pickle` or the pickle opcode properties. If the file is longer than the 10 MB scanned, they carry `aisbom:pickle:scan_incomplete`.

- **The Action's telemetry has one new param, `is_fork_pr`.** When the PR comment can't be posted, `github_action_run` carries `true`, `false` or `unknown`. No repo name or id is sent.

- **The standalone binaries read a few unusual `requirements.txt` lines differently.** They now include `packaging` 26.4 instead of 26.3. Three kinds of line that 1.8.1 listed are now left out of the SBOM, with the warning described under Fixed: `foo===` with no version, a URL containing a non-breaking or em space, and a marker nested more than 200 parentheses deep. `foo===1.0, >=0.5`, with the space after the comma, was left out and is now listed. Exit codes are unchanged. A `pip` install can already have 26.4, because the allowed range is unchanged.

### Security

- **Imports made by the pickle `INST` opcode are now checked.** `INST` imports a name and calls it in one step, and the scanner did not look at the name. A pickle that ran `os.system` this way was rated MEDIUM with exit `0`, with or without `--strict`. It is now judged like any other import. `--lint` checks it too. Files that passed before can now be CRITICAL.

- **A pickle that resembles a compressed file is now disassembled.** Some pickles begin with bytes that also look like a zlib or bzip2 header. In a `.pkl`, `.joblib`, `.dill` or `.pickle` file these were reported as `MEDIUM (Unscanned Container: …)` and no import was read. If the compression can't be opened, or a pickle could start with the same bytes, the file itself is now scanned as a pickle. One that turns out to be an ordinary pickle is reported as `MEDIUM (Pickle Present)`.

- **Python 2 names that Python 3 rewrites on load are now checked.** Below pickle protocol 3, Python reads `__builtin__.eval` as `builtins.eval` and `commands.getoutput` as `subprocess.getoutput`. Without `--strict` these were not recognized, and the file was not rated CRITICAL. They are reported as the file spells them.

- **Strings written with the older pickle opcodes are now read, and what is on the stack is followed.** A module or function name pushed by `STRING`, `BINSTRING` or `SHORT_BINSTRING` was ignored, so `os.system` built that way, or an `operator.methodcaller("system")` call, was missed with or without `--strict`. Names that were missed because a decoy string was pushed and popped, or because the arguments came from the pickle's memo, are found too. An unidentified binary that spells such an import anywhere stays `CRITICAL (Legacy Binary)`. The ordinary large pickles we timed take up to about 45% longer to read than in 1.8.1. Filler made of these opcodes can take several times as long.

- **A compressed pickle that is damaged near the end no longer hides its contents.** One wrong checksum byte in a compressed `.joblib`, `.pkl`, `.dill` or `.pickle` made the scanner discard everything it had decompressed and report `MEDIUM (Unscanned Container: …)`. A loader can run the payload before it reaches the checksum. What was decompressed is now scanned, and the file is marked incomplete: `MEDIUM (Pickle Scan Incomplete)` if nothing dangerous is found. Files that passed before can now be CRITICAL.

- **Dotted names in protocol 4 and 5 pickles are now followed.** From protocol 4, Python looks up `posixpath` / `os.system` one attribute at a time, so it runs `os.system`. The scanner compared the whole dotted name and missed it, with or without `--strict`. `--strict` now also flags a dotted name that passes through a standard-library module it doesn't allow, such as `torch` / `os.remove`. The scanner doesn't import modules, so a module stored under an unrelated name may not be recognized.

- **LZMA files with a small dictionary or unusual properties are now opened.** joblib recognizes LZMA by its first two bytes, but the scanner wanted three. A `.joblib` or `.pkl` compressed with a 4, 6 or 8 KB dictionary was rated LOW with exit `0`, and its contents were never read. LZMA files with other properties, which take an explicit `lzma.open` to load, are now read too. In a `.bin`, `.pt` or `.pth`, one whose contents could run on load is CRITICAL. Files that passed before can now be CRITICAL.

- **Importing a module's namespace is now reported.** `functools.__builtins__` is a dictionary that holds `eval`, so `operator.getitem` could fetch and run it with no dangerous name in the file, with or without `--strict`. Imports of `__builtins__` or `__globals__`, or of a dotted name that passes through one or through `__dict__`, are now CRITICAL, and so are `builtins.vars`, `globals` and `locals`, which return such a namespace. A module's `__dict__` on its own is reported only if the same pickle calls something, because `dill` writes one to save a module's contents.

- **Names that a pickle fetches or builds at load time are now checked.** Three routes reached a sink without the file importing it by name, with or without `--strict`, and each is now CRITICAL:
  - `getattr` on something imported is judged as the dotted name it amounts to, so `getattr(posixpath.os, "system")` is `posixpath.os.system`. On anything else, a name that reaches a namespace, such as `__globals__`, is reported. Bound methods, which Python pickles with `getattr`, stay clean whatever they are called.
  - An import whose module or name is the result of a call made during the load, such as a string decoded with `codecs`, is reported as `UNRESOLVED_IMPORT`. So is such a name handed to `getattr`, `operator.methodcaller` or `operator.attrgetter`.
  - `functools.partial` around `methodcaller`, `attrgetter` or `getattr` is judged by the arguments it is given, including those added when it is called and those Python restores when it unpickles a partial.

  The ordinary large pickles we timed take up to about 11% longer to read.

- **Every compressed stream in a file is now read.** Python's gzip, bzip2 and LZMA readers join streams that follow one another. The scanner read the first and treated the file as fully scanned, so a payload in a later one was missed. Gzip headers that Python accepts and zlib refuses are read too. A file with more than 4,096 streams, or with data that opens like another stream and can't be read, is marked incomplete.

- **Filler bytes can no longer exhaust the search for imports in bytes that don't disassemble.** Filler placed ahead of a payload could use up the search's limits, and a quarter of a megabyte of it took about 30 seconds. Only known dangerous names count towards the limit now, and the 10 MB filler files we tested each take under 10 seconds on a recent laptop.

### Fixed

- **`aisbom diff` refuses files it can't compare.** The error names the file and says that `diff` reads CycloneDX SBOMs only. Refused: SPDX 2.3 and 3.0 files (what `scan --format spdx` writes), both VEX files that `scan --vex` writes, a file whose `bomFormat` is not `CycloneDX`, and a JSON object with neither `bomFormat` nor `components`. To compare, pass the SBOM that `scan --format json` writes. A CycloneDX SBOM with no components, which a scan that finds nothing writes, still compares, and so does a file with a `components` list and no `bomFormat`.

- **`aisbom diff` names the problem in a malformed SBOM.** A `components` value that isn't a list, or a component with missing or wrongly typed fields, now exits `1` with a message naming the file and the field. It used to fail with a bare Python error.

- **A safetensors file whose license isn't text no longer stops the scan.** A list, object, number or boolean in the header's `license` crashed CycloneDX output, so no SBOM was written for any file. The file is now reported under "Could not read" with exit `1`, and the rest of the scan completes. An empty list or object, `0` and `false` are reported too; they used to pass with exit `0`. A `null` license still counts as none.

- **A scanned file can no longer stop the scan through the text it is shown with.** File paths, licenses, threat details and error messages were read as terminal markup, and a value such as `[/x]` in a path ended the run before an SBOM was written, with exit `1` even when a file was CRITICAL. They are now shown as written in `scan`, `comply`, `score` and `diff`. Control characters, line breaks and characters that can't be encoded are shown as escapes there and in the Markdown report, so a file name can't start a new log line.

- **A safetensors tensor shape can no longer stop the scan.** A shape whose element count was too long to print ended the run. A parameter count above 2^63-1 is now left out, as it already was for GGUF.

- **A GGUF chat template's printed text is no longer read as code.** Text outside `{{ }}` and `{% %}`, or inside `{% raw %}`, can't make a call, but a phrase such as "operating system." in a bundled prompt scored CRITICAL. Attribute names such as `__class__` and the `|attr()` filter are still reported anywhere in the template, because a template can capture its own text and use it as an attribute name. Templates written for an engine with custom delimiters are no longer checked for calls outside the standard ones.

- **Three ways to hide a call in a chat template no longer work.** Two apostrophes in ordinary text, a `{#` inside a string, or a quote inside `{% raw %}` made the scanner skip the code between them, so a call to `os.system` could be missed and the file rated LOW. A template whose blocks don't close is now read to the end with nothing skipped. Inclusion tags written `{%+` are reported, and a template of repeated `{#` no longer slows the scan. Models that passed before can now be CRITICAL.

- **Chat-template calls and attribute names written as strings are reported.** `os['system'](1)`, `'__cl' ~ 'ass__'`, names spelled with string escapes, `map('attr', ...)` and `{% filter attr(...) %}` passed before and are now CRITICAL. A call on a computed value, such as `x[y](...)`, is a new MEDIUM finding, `JINJA_COMPUTED_CALL`. It doesn't change the exit code. With `--vex`, a template with only that finding is `under_investigation`. A few ordinary templates make such calls. The check still has limits: for example, it does not follow a method stored in a variable, or a name assembled from variables.

- **Two ordinary chat-template shapes are no longer CRITICAL.** `lipsum is defined` (also `cycler`, `joiner`) asks which engine is rendering. `ns.system` reads a field on the template's own `{% set ns = namespace(...) %}`. Calling that field, using those names any other way, or binding `ns` or `namespace` to anything else is still reported.

- **A `requirements.txt` line that can't be read is now reported.** A line such as `foo==` was left out of the SBOM with no message. `scan`, `score` and `comply` now print a warning on stderr with the file and line number. Exit codes and the written files are unchanged.

- **A `requirements.txt` line that names no package is now reported.** A line such as `./pkg` or `git+https://github.com/a/b` without `#egg=` was left out of the SBOM with no message. It now gets the same kind of warning. `-e .` and `.[extras]` stay silent because they install the project itself. Exit codes and the written files are unchanged.

- **A crafted `requirements.txt` can no longer stall a scan.** A 338-byte wheel URL took 11 seconds to read, and a line of 20,000 spaces took 2. Lines, requirements and files over a size limit are now skipped and reported. The README lists the limits. A `requirements.txt` over 4 MB is reported as unreadable, which exits `1`.

## 1.8.1 — 2026-11-29

> **If you use the GitHub Action, update to this release.** A crafted license in a model file could turn a CRITICAL finding into "No CRITICAL or HIGH risks found" in the Action's PR comment. Workflows on `@v1` get the fix automatically. Workflows pinned to a tag or commit need to move to `v1.8.1`. The scanner and its output are the same as in 1.8.0.

### Security

- **A model file can no longer change its own result in the GitHub Action's PR comment.** The comment read the risk level from text that also holds the file's license. A `|` in that license could turn a CRITICAL finding into "No CRITICAL or HIGH risks found", in the comment and in the Action's telemetry. With `comment-on-clean: false`, it could also stop the comment being posted. The scan, the SBOM and the job's exit code were not affected, so a job with the default `fail-on-risk: true` still failed. File names, licenses, threat details and the scanned directory are now also shown as literal text, so they can't add links, images, mentions or table rows to the comment. Values over 300 characters are cut short.

## 1.8.0 — 2026-11-27

> **New command: `aisbom comply`.** It scans a target and writes a folder of documents for the EU AI Act or an FDA §524B submission, filled in only from what the scan read. Everything else is left as `TODO (provider)`. See [docs/comply.md](docs/comply.md).
>
> **`aisbom comply --framework fda` contacts two services `aisbom scan` never does.** It sends each exact-pinned package **name** (not its version) to `endoflife.date` for end-of-support dates, and downloads the public CISA Known Exploited Vulnerabilities catalogue, which sends nothing about your project. `comply` also makes the PyPI and Hugging Face lookups `scan` makes, and FDA packs query OSV as `scan --vex` does. `--no-eol-lookup`, `--no-kev-lookup`, `--no-osv` and `--no-hf-lookup` each turn one off, and `--offline` turns off all of them. The README's Telemetry & Privacy section describes each one.
>
> **A URL target that nothing scans now exits `1` instead of `0`.** `aisbom scan https://example.com/bundle.zip`, or any URL whose extension no scanner claims, found no file, reported no error and passed as a clean scan. It now fails with `Unsupported file type`, as a named local file already did. **A pipeline that scans such a URL today will start failing.** The URL was never examined.

### New

- **`aisbom comply` documentation packs.**
  - `--framework eu-ai-act` writes an Annex XI technical-documentation skeleton and an Article 53 public summary of training content, in the sections of the Commission's July 2025 template.
  - `--framework fda` writes the SBOM, the VEX that `scan --vex` produces, `component-support.csv` (supplier, support level and end-of-support date per component) and `vulnerabilities.csv` (one row per dependency CVE).

  Each pre-filled value names its source. From the scan and the model card: task, architecture, licence, declared datasets, base model and languages, file formats, hashes and security findings. Some values are labelled *AIsbom's mapping* because they are readings, not quotations: input and output modality from the task, and the supplier. A model's supplier is its Hugging Face repository owner. It is left TODO for a fine-tune of another organisation's model, and for a repo tagged as a quantisation that names no base model. An unquantised copy whose card names no base model still shows the uploader, so check each supplier. A package's supplier is the author its PyPI release declares.

  The parameter count is Hugging Face's own total, a sum of the tensor shapes in safetensors or GGUF headers when the scan has every file of the set, or both side by side. A GGUF count includes every stored tensor, so it can be higher than the model card's figure when a converter stored a shared weight twice.

  For FDA packs, end-of-support dates come from endoflife.date for the exact-pinned packages it tracks. Each dependency CVE carries the date CISA added it to KEV, a blank when the catalogue doesn't list it, or `TODO (provider)` when the lookup didn't run. A blank is not evidence that a vulnerability can't be exploited.

  The pack describes files, not your organisation, and is not legal advice. `comply` exits `1` and writes nothing when any part of the target can't be read; otherwise it exits `0` whatever the findings, so gate CI with `aisbom scan`.
- **`comply` answers file.** `--write-answers-template comply.yaml` writes a starter file listing every field id and the scanned components. Fill it in and pass `--answers comply.yaml` on every run. Answers are tagged *provider-supplied* and never replace a value the scan read; when both exist, the document shows both. A malformed file or an unknown field id stops the run with exit `1` before scanning. The file is read locally and never sent anywhere.
- **Hugging Face page URLs are scanned.** Pasting a model's web address used to find nothing and exit `0`. Now:
  - `https://huggingface.co/<owner>/<repo>` and `…/tree/main` are scanned as `hf://<owner>/<repo>`.
  - `…/blob/<revision>/<path>` is scanned as the file at `…/resolve/<revision>/<path>`, in a model repo, a dataset or a Space.

  A dim line on stderr says which target was scanned, so you can put that form in your pipeline. Pages with no exact equivalent exit `1` with the target to use instead. These are a branch or a subfolder (`tree/dev`, `tree/main/onnx`), a dataset or Space repo page, or anything else that isn't a model repo. An `hf://` target reads every file at `main`, so following a branch or subfolder page would scan files you didn't name. `cli_error` telemetry reports a refused page as `UnsupportedHFPageURL`. The URL and repo id are never sent.
- **GitHub Action: `fail-on-scan-error` input.** When `aisbom scan` exits `1` (a directory that doesn't exist, a file it couldn't parse, an unreadable model file such as a git-LFS pointer stub), the Action used to end the job green with nothing said. It now adds a warning annotation to the run, and fails the job with exit `1` when you set `fail-on-scan-error: true`. **The default stays `false` for now and becomes `true` in the next major release**, so a workflow that checks out without `git lfs pull` will start failing then. Turn it on now to find out.

### Fixed

- **A version range in `requirements.txt` is no longer recorded as a version.** `torch>=2.0` produced a component at version `2.0`, which says nothing about what is installed. A dependency now has a version only when it is an exact pin (`==` or `===`, no wildcard). Any other specifier (`>=2.0`, `~=2.31`, `>=1.10,<2`, `==2.*`) goes in the `aisbom:requirement:specifier` property in CycloneDX and in the package comment in SPDX 2.3 and 3.0. A bare name such as `numpy` no longer carries `"unknown"` as its SPDX version. In SPDX the package ID follows the version, so `SPDXRef-Lib-torch-2.0` becomes `SPDXRef-Lib-torch-unknown`.

  Exact pins now carry a purl, `pkg:pypi/<name>@<version>`, with the name normalised (`Zope_Interface` → `zope-interface`) and a local version's `+` encoded as `%2B`. It is the CycloneDX `purl` field, an SPDX 2.3 `PACKAGE_MANAGER` external reference, and SPDX 3.0 `software_packageUrl`. Tools that read VEX can match AIsbom's CVE statements to these components by purl.

  **Comparing against a baseline from an earlier version:** `aisbom diff` shows each range dependency as changed, for example `torch  Ver: 2.0 -> unknown`. That is the old, wrong version being dropped, not a change in your requirements. Exact pins and bare names show no change. The diff still exits `0`. Regenerate the baseline with this version to clear it. The app.aisbom.io drift view compares model components only and is unaffected.
- **The GitHub Action no longer reports a stale SBOM.** If the scan failed before writing its output, an `sbom.json` already in the workspace (from an earlier step, or committed to the repo) was commented on the PR and uploaded to the dashboard as if it were this run's result. The Action now deletes its output file and the matching VEX files before scanning, so a scan that writes nothing produces no comment and no upload.
- **A stalled Hugging Face API no longer hangs a scan.** The `hf://` file listing and the range reads for each file now time out after 10 seconds without a connection or 60 seconds without data. A timeout fails the scan with exit `1` and a message that says it timed out, instead of waiting forever. The limit applies to silence, not to total time, so a slow transfer that keeps sending is never cut off.
- **A network failure part-way through a file is reported as a fetch failure.** It used to be reported as a file that could not be parsed, with the raw exception text.
- **A query string no longer hides a URL's extension.** `https://…/model.safetensors?download=true` was skipped as an unknown file type. It is now scanned.
- **Same-named model files in different folders are no longer merged in `aisbom diff`.** A local scan of a tree with `a/model.onnx` and `b/model.onnx` produced two components both named `model.onnx`, and `aisbom diff` compared only one of them. A file in a subfolder of the scanned directory is now named by its path inside that directory, with forward slashes on every OS (`a/model.onnx`). Files at the top of the scanned directory, and a file scanned on its own, keep their bare filename. Folders above the scanned directory are never part of the name. The component's `bom-ref` (`artifact-<n>-<name>`) and SPDX ID follow the new name. `hf://` scans already named files this way.

  **Comparing against a baseline from an earlier version:** `aisbom diff` now matches a removed and an added component that have the same SHA-256 and shows them as one `Renamed` row, so a nested file is not reported as deleted and re-added, and a rename alone never fails the diff. The drift view and alerts on the app.aisbom.io dashboard already match renamed files the same way. Run the comparison with this version or later. One case still shows as added and removed: identical files at two paths that an earlier version merged into a single name. Neither copy counts as a new CRITICAL finding when the baseline already had those bytes as CRITICAL.
- **Standalone binaries no longer advertise brotli.** The frozen binaries bundled the `brotli` module through a development-only dependency, so every remote scan sent `Accept-Encoding: br`. It is now left out of the build, and the build fails if it comes back. The PyPI package is unchanged.

### Changed

- **CycloneDX SBOMs carry more of what a model card and the model files declare.** Each is a new property or field that replaces nothing, and risk levels and the `description` string are unaffected. They come from responses and file headers the scan already reads, so no new kind of request is made. The PyPI cache format changed to hold the author, so the first scan after upgrading fetches each pinned package from PyPI again, even if 1.7.0 had cached it.
  - From Hugging Face: `aisbom:hf:author`, `aisbom:hf:base_model`, `aisbom:hf:language`, `aisbom:hf:created_at` (left out for the placeholder date that every repository older than Hugging Face's 2022 migration carries), `aisbom:hf:parameters_total`, and `aisbom:hf:quantization_tag` (quantisation-format tags only). Also the card's CO2 emissions as `aisbom:hf:co2_eq_emissions` with its `source`, `training_type`, `geographical_location` and `hardware_used`, and its `model-index` results as `modelCard.quantitativeAnalysis.performanceMetrics` (at most 50 per model; `aisbom:hf:model_index_truncated` records the declared count when cut).
  - From the files: `aisbom:safetensors:parameters` and `aisbom:gguf:parameters` per file, `set_parameters` and `set_shards` on each file of a complete set, and `aisbom:gguf:split_count`.
  - On dependencies: `aisbom:pypi:author`, from the same PyPI response that gives the licence.

  `aisbom comply` reads these. `aisbom diff` does not compare properties, so it shows no change from them.

### Security

- **The standalone binaries now bundle certifi 2026.10.23**, for [GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2). `pip install` and the GitHub Action image already resolve the current certifi.

## 1.7.0 — 2026-10-25

> **Scans now contact PyPI by default.** When a scan finds exact `requirements.txt` pins such as `transformers==5.13.1`, it requests each pinned package name and version from `pypi.org` to read that release's declared license. Nothing else is sent. The GitHub Action and `aisbom score` do the same.
>
> **Local scans can now contact Hugging Face.** A local model file in the Hugging Face cache layout, or next to a `config.json` whose `_name_or_path` names a repo, makes the scan fetch that repo's file list and model card from `huggingface.co`. What is sent is the repo id and, for a cached file, the commit from its path. The file's hash is compared on your machine. If `HF_TOKEN` is set, it is sent to `huggingface.co`, as for `hf://` scans. A tree with neither kind of file makes no request. Pass `--no-hf-lookup` or set `AISBOM_NO_HF_LOOKUP=1` to turn this off.
>
> **`--offline` turns off every network request**: both of these, the OSV lookup, telemetry and the update check. `AISBOM_OFFLINE=1` does the same.
>
> **Unreadable model files now exit `1` instead of `0`.** A file that no parser could read — a git-LFS pointer stub, an empty file, a truncated stream, a file in no recognised format — was reported as `Risk: LOW` with a confident framework label and passed as a clean scan. It is now reported as an error and exits `1`. **If your tree contains such files, a pipeline that passes today will start failing.** That is the intended signal: those files were never examined, and `--fail-on-risk` was reading `LOW` on an artifact nothing had opened. The exit-code table in the README has always documented exit `1` for "a file failed to parse".

### New

- **Dependency licenses from PyPI.** Library components parsed from `requirements.txt` now carry the license their package declares on PyPI, in the standard `licenses[]` field, with an `aisbom:license:source` property of `pypi`. Only exact `==` pins are looked up. Ranges such as `torch>=2.0` don't say which release is installed, so they are skipped and counted in the scan summary. The PEP 639 `License-Expression` is used first, then a valid SPDX identifier or expression in the `license` field, then a classifier that names exactly one license. A license text pasted into the field, or a classifier such as `BSD License` that doesn't say which BSD, gives no license rather than a guessed one.

  In SPDX 2.3 output, SPDX-valid values become `licenseDeclared`, and `licenseConcluded` stays `NOASSERTION`. The license never affects the legal-risk status of model files. Results are cached in `~/.aisbom/pypi_license_cache.json`: 30 days for a resolved license, 24 hours for a package that declares none. If PyPI can't be reached, those dependencies carry no license, the scan prints a warning, and exit codes are unchanged. The lookup runs only for CycloneDX and SPDX 2.3 output, the two formats with a field for it.

- **Model cards for local files downloaded from Hugging Face.** A local model file can now get the same `modelCard` data an `hf://` scan produces. The evidence is either the Hugging Face cache path (`models--<org>--<name>/snapshots/<commit>/`) or a `config.json` beside the file whose `_name_or_path` is a repo id. The card is added only if the file's hash appears in that repo's file list, and an `aisbom:hf:match` property records which evidence matched. A file whose bytes aren't in the repo, such as a fine-tune that still names its base model, gets no card. Neither does a file that matches more than one repo. The lookup runs for CycloneDX 1.7 and SPDX 3.0 output, and in `aisbom score`.

- **`--offline` for air-gapped scans.** `aisbom scan --offline` and `aisbom score --offline` make no network access: no PyPI, OSV or Hugging Face lookup, no telemetry and no update check. `AISBOM_OFFLINE=1` does the same for any command. `hf://` and `https://` targets and `--share` are refused with exit `1`, because each needs the network. The SBOM is otherwise the same, minus the dependency licenses, CVE statements and model cards those lookups would have added. The air-gapped guide now recommends it.

### Fixed

- **Common non-pickle weights files no longer score `CRITICAL (Legacy Binary)`.** A `.pt`/`.pth`/`.bin` that was not a zip, a pickle, or a path config fell into a catch-all that rated it CRITICAL and exited `2`. In a scan of the 500 most-downloaded Hugging Face models, every HIGH or CRITICAL result came from that catch-all and none was a payload. Three weights formats are now recognised by their content and rated `LOW`, like SafeTensors and GGUF, because none is a pickle or runs code on load:
  - **CTranslate2** `model.bin`, which covers every faster-whisper model: recognised by its version header and spec name (`WhisperSpec`, …).
  - **OpenVINO IR** `.bin`: recognised only when its same-name `.xml` graph sits beside it. On `hf://` scans, the repo listing is checked first, so a `.bin` with no graph costs no extra request.
  - **Core ML** `weight.bin` inside an `.mlpackage` or compiled `.mlmodelc`: recognised by its weight-blob header.

  Their components carry `aisbom:format` values `ctranslate2`, `openvino` and `coreml`. The pickle scan still runs first, so a payload under any of these names is still CRITICAL. A `.bin` matching none of them is still `CRITICAL (Legacy Binary)`. With recursive `hf://` scans (below), this is what keeps `hf://sentence-transformers/all-MiniLM-L6-v2` and `hf://google-bert/bert-base-uncased` from failing on their `openvino/` and `coreml/` folders.

- **ONNX, SafeTensors and GGUF files with a PyTorch extension are inspected as what they are.** Dispatch used to be by extension alone, so an ONNX model saved as `.pt` went through the pickle path and came out `CRITICAL (Legacy Binary)`. Such a file now goes to its own format's inspector. The component is marked `identified_by_content` in its details.

- **A failed read of a torch checkpoint is an error, not `CRITICAL`.** Python's zip check swallows network errors, so one failed Range request on a remote checkpoint made an ordinary torch zip look like an unknown binary. A file that starts with a zip header now gets a second check. If it still won't open, it is reported as unreadable (`TruncatedStream`, exit `1`) with the underlying error, never as a verdict. A local truncated zip gets the same treatment, so its `unreadable_type` changes from `UnrecognizedFormat` to `TruncatedStream`.

- **`scan hf://` now scans model files in subfolders.** The Hugging Face file listing was read without `recursive=true` and only its first page was used, so every supported file under a folder (`onnx/`, `unet/`, `text_encoder/`, …) was skipped without a word. A repo whose weights all live in subfolders scanned as "No AI models found" and exited `0`. The listing now reaches every depth and follows every page. A failure on any page fails the scan the way a first-page failure always has, and a next-page link that leaves `huggingface.co` is refused, since the token is sent with each page. **Expect more components, and possibly new findings, from repos you already scan.**

- **"Could not read it" is no longer reported as "read it, it's clean".** `LOW` asserts that AIsbom opened an artifact and found nothing dangerous; for a file no parser could read, the honest answer is different. Five inspectors already recorded their own parse failure internally and nothing ever consulted it, so a truncated zip, a two-byte pickle, 200 bytes of random data named `.safetensors`, and a plain-text `.pt` all graded `LOW` at exit `0`.

  Such files now land in the scan's error list, print in their own **Could not read** section, and exit `1`. They still appear in the SBOM — an auditor needs to see the file was present — but carry no framework label and no risk verdict, marked with `aisbom:unreadable` and `aisbom:unreadable_type` properties. A format label is applied only when that format's parser actually succeeded, so random bytes are no longer described as SafeTensors. `aisbom score` consequently refuses to grade a scan containing one.

  A **git-LFS pointer** gets its own message naming the remedy (`git lfs pull`), since that is a configuration problem rather than a corrupt artifact and is the most common unreadable `.safetensors` in practice.

- **`UNKNOWN` verdicts have a consequence.** An unparseable GGUF, Keras or ONNX file was already labelled honestly, but `UNKNOWN` scores below `LOW` in the risk ranking, so those scans exited `0` and the file rated *safer* than a clean model. They now exit `1` like every other unreadable file.

- **A text `.pt` or `.bin` is no longer classified as a Python path config.** `.pth` is legitimately also a Python path-configuration format, and any text file in those three extensions inherited that classification — so an HTML error page saved over a checkpoint scored `LOW`. The classification is now `.pth`-only and validates against that format's actual spec (`import` statements and bare paths), verified against every `.pth` file in a real virtualenv.

- **A SafeTensors header longer than the file is rejected before it is read.** Random bytes decode to an astronomical declared header length; that is now bounded by the bytes actually present, which replaces an internal `OverflowError` with a message saying what is wrong with the file.

### Changed

- **`hf://` components in subfolders are named by their path in the repo.** `onnx/model.onnx` and `openvino/model.onnx` are now two distinguishable components rather than two named `model.onnx`. Files at the repo root keep the bare filename they had before, so existing `aisbom diff` baselines still match them.

- **A file listing that has to stop early is an error.** The listing is capped at 100 pages (about 100,000 entries) so a pathological repo cannot hold a scan forever. If the cap is reached, everything listed is still scanned, and the scan reports `ListingTruncated` and exits `1` instead of passing on a partial view. `cli_error` telemetry carries `ListingTruncated` as its `error_type`.

- **Telemetry reports unreadable files.** `cli_scan` gains `unreadable_count` and `unreadable_types` (a closed set: `LfsPointer`, `EmptyFile`, `TruncatedStream`, `UnrecognizedFormat`), so a wave of failed downloads is distinguishable from a wave of clones missing `git lfs pull`. Paths are never sent. `AISBOM_NO_TELEMETRY=1` still turns telemetry off.

## 1.6.0 — 2026-09-14

> **`--vex` now contacts a third-party service.** When a `--vex` scan finds exact `requirements.txt` pins, it sends each pinned package name and version to the public OSV API at `api.osv.dev`. Nothing else is sent. Pass `--no-osv` or set `AISBOM_NO_OSV=1` to turn this off. The GitHub Action runs `--vex` whenever its `token` input is set, so those runs make the lookup too.
>
> **Dependency `bom-ref`s are now stable.** `requirements.txt` components in CycloneDX output are given `dependency-<n>-<name>` instead of a new random value on every run, so scanning the same input twice produces the same references.

### New

- **CVE statements for pinned Python dependencies.** `aisbom scan --vex` looks up each exact `requirements.txt` pin in OSV and adds one statement per advisory to the same OpenVEX and CycloneDX VEX documents that carry the model findings. Statements are keyed on the CVE, or on the GHSA/PYSEC id when an advisory has none. A statement is `affected` only when OSV and AIsbom's own check of the advisory's version ranges agree; otherwise it is `under_investigation`. Range specifiers such as `torch>=2.0` are skipped and counted in the scan summary. Results are cached for 24 hours in `~/.aisbom/osv_cache.json`.

  If OSV can't be reached or returns something unexpected, the scan prints a warning and the documents carry no CVE statements. Exit codes and model findings are unaffected. A scan without `--vex` never contacts OSV.

### Changed

- **Telemetry reports unusable scan targets.** A missing path, a broken symlink or a file no scanner recognises now sends a `cli_error` event with one of three fixed reasons (`MissingTarget`, `UnsupportedFileType`, `NotAFileOrDirectory`), and `cli_scan` gains a `target_error_count` field. The path is never sent. These runs now count toward the repeated-failure hint instead of resetting it. `AISBOM_NO_TELEMETRY=1` still turns telemetry off.

- **Large Action uploads fall back to the SBOM alone.** If the SBOM and its VEX documents together would exceed 1 MiB, the Action uploads only the SBOM and logs that it did, rather than having the whole request rejected.

### Fixed

- **The macOS Intel binary is built for Intel.** Every `aisbom-macos-amd64` asset published before this release, v0.7.0 through v1.5.0, is an arm64 executable and does not run on an Intel Mac. The build ran on an Apple Silicon runner. It now runs on an Intel runner, and a release fails if any binary's architecture doesn't match its asset name. The PyPI package was not affected. Intel Mac users on an earlier release can download the 1.6.0 asset or `pip install aisbom-cli`.

### What's not changing

Model scanning, detection coverage, output formats and the meaning of each exit code are identical to 1.5.0.

## 1.5.0 — 2026-09-07

> **Behaviour change for GitHub Action users with `token` set.** Two of them: VEX documents are now generated and uploaded with the SBOM, and a scan that finds CRITICAL artifacts now reaches your dashboard where it previously did not.

### New

- **The hosted dashboard can show whether a finding is exploitable, not just that it exists.** `aisbom scan --vex` (added in 1.4.0) wrote its VEX documents to the runner and stopped there — the Action uploaded only the SBOM, so a connected repo's inventory could describe what the repo contained and never whether any of it was actually exploitable.

  Setting the Action's `token` input now also runs the scan with `--vex`, and the resulting OpenVEX and CycloneDX VEX documents are uploaded with the SBOM in one request. The upload log group reports how many were sent (`vex-documents=N`).

  Generation is tied to the platform opt-in. With no `token`, `--vex` is not passed, no VEX files are written into the workspace, and no request is made — the scan behaves exactly as in 1.4.0. The documents are derived entirely from findings already described in the SBOM and carry no new information about your files.

### Fixed

- **A scan with CRITICAL findings never reached the dashboard.** `aisbom scan` exits 2 on a CRITICAL finding but still writes its SBOM. The Action honoured `fail-on-risk` — true by default — before running the platform upload, so the job stopped and uploaded nothing. The hosted inventory was silently omitting the repos that most needed to be in it, and had done so since the dashboard upload first shipped.

  The upload now runs before both exit gates. Exit codes are unchanged for every case that could previously occur; where a CRITICAL scan also has a failed upload, the job exits 2 rather than 3, so a required check reports the dangerous model rather than the plumbing. A repo whose scans always failed on CRITICAL may now appear in the inventory for the first time, showing findings that were always present.

- **A corrupt VEX document no longer costs the upload.** An unreadable or non-object sibling file is skipped with a log line; the SBOM still reaches the inventory. An SBOM that cannot be parsed is posted as-is rather than wrapped, so the server returns its own rejection reason.

### What's not changing

Scanner behaviour, detection coverage, output formats and the meaning of each exit code are identical to 1.4.0. Sharing stays opt-in and off by default; `--vex` never triggers a share upload. `aisbom scan --vex` on the command line is unchanged.

## 1.4.0 — 2026-09-07

> **Behaviour change for GitHub Action users.** SBOM sharing is now opt-in and off by default. Until this release the Action ran the scan with `--share --share-yes` hardcoded, uploading the full SBOM to aisbom.io on every run and minting a publicly-readable 30-day link.
>
> **New default SBOM spec version.** `--format json` now emits CycloneDX 1.7 rather than 1.6.

### New

- **CycloneDX 1.7 is the default, with an ML-BOM `modelCard` block.** Model components carry a typed `modelParameters` section — task, architecture family, and training datasets — read from the Hugging Face model card on `hf://` scans. `modelCard` is emitted for 1.7 only; asking for an older schema version keeps the document shape older consumers expect.

- **`aisbom score` grades an AIBOM for completeness.** A new subcommand that answers a different question from `scan`: not "is this model dangerous" but "is this document good enough to be the compliance artifact you are about to hand someone". Seven weighted dimensions — component identity, integrity hashes, licenses, model-card coverage, dataset provenance, VEX presence, and document provenance — with a letter grade, a per-dimension breakdown, and the specific gaps behind each. `--fail-under` gates CI on the result; JSON output is available for programmatic use. CycloneDX input only.

- **`aisbom scan --vex` emits VEX documents.** OpenVEX 0.2.0 and CycloneDX VEX written alongside the SBOM, stating per finding whether each scanned artifact is actually affected. `--vex-format openvex|cyclonedx|both` selects the flavour and `--vex-baseline <old-sbom.json>` unlocks the `fixed` status. Statements are keyed on AIsbom finding classes rather than CVEs: what AIsbom detects lives inside a model file, which will not have a CVE because the file is the payload rather than a component with a patchable defect. Requires `--format json`.

- **`--spdx-version 3.0` emits SPDX 3.0 JSON-LD with the AI Profile.** 2.3 remains the default, so existing `--format spdx` output is unchanged.

### Changed

- **Action SBOM sharing is opt-in.** Controlled by a new `share` input, defaulting to `false`. With it unset, no request reaches aisbom.io and the `share-url` output is empty. If you consume that output or want the hosted viewer link in PR comments, you now have to ask for it with `share: true`.

- **The PR comment link is gated on the same input.** The comment previously recovered the viewer URL by scraping the scan log with a URL-shaped regex, independently of the share setting — so a URL-shaped scan target could have put a link in a comment on a run that shared nothing.

- **Two documentation claims corrected.** `AISBOM_NO_TELEMETRY=1` was documented as disabling the share upload; it does not — it withholds the `cli_share_created` event only, and dropping `--share` is what stops the upload. The privacy sections now state which network call each input enables, and describe the telemetry payload separately from the SBOM upload paths.

### Fixed

- **Standalone binaries are smoke-tested before release assets are uploaded**, so a frozen build that cannot start is caught at build time rather than by whoever downloads it.

## 1.3.3 — 2026-08-29

### Security

- **A 64KB literal ahead of a payload no longer hides it from discovery.** v1.3.2 identifies unclaimed files by content, reading a 64KB head and re-reading with a larger budget only when that head looked like an unfinished pickle. The signal for "unfinished" was *at least one opcode parsed* — and a pickle that opens with a single literal bigger than the first read completes **no** opcodes, so the larger read never happened and the file was never discovered.

  The practical effect: the limit v1.3.2 documented as needing "a 16MB-plus literal" was in fact reachable with roughly **64KB**. Measured on the released code, a 65,000-byte pad was caught and a 70,000-byte pad was not.

  Discovery now also re-reads when the first opcode declares an argument that runs past the buffer. Length-prefixed arguments are read exactly; newline-terminated ones are admitted only for the few opcodes that can genuinely begin a pickle, and only when the following byte matches what that opcode's argument must start with — which is what keeps a parquet file (`PAR1`, where `P` is a valid opcode byte) from being re-read to the cap. The documented 16MB ceiling is now the real one: verified caught at 16,773,120 bytes and not discovered at 16,781,312.

  Only affects files whose extension nothing claims. A padded payload under a recognized extension was always caught.

## 1.3.2 — 2026-08-18

> **New components in your SBOM.** Five extensions that were previously skipped are now scanned, *and* files carrying no recognized extension at all are now opened when their bytes are a pickle — so a repo containing them will produce more components than before and may newly exit `2`. Nothing that was already scanned changes verdict — the old-vs-new differential across the bypass corpus and 134 fixture verdicts is empty in both modes. The scorecard moves from 8/11 to 9/11.

### Security

- **A payload no longer hides behind an unexpected file extension** (CVE-2025-1889 class). Discovery decided what to open from a file's suffix alone, so a pickle named `config.p` — or `weights.dat`, or a file with no extension — was never opened, and the scan reported "No AI models found" and exited `0`. A clean bill of health on a directory carrying a reverse shell. Files nothing claims by name are now identified by content.

  Adding `.p` to the extension list was deliberately rejected: the technique is *any* unexpected suffix, and the attacker picks the name. The check validates the pickle stack rather than trusting that bytes parse as opcodes — `.` is the STOP opcode, so a weaker "reaches STOP" rule claimed JavaScript, stylesheets and a man page when measured against a real `node_modules`. Validation runs on the prefix ending at the first STOP, so a payload followed by a corrupt tail is still caught rather than discarded with its own garbage.

  Reads are bounded — 64KB per unclaimed file, escalating only for a stream that parses cleanly and has not yet ended, capped at the same budget the inspector uses. Known limit: a pickle whose *first* opcode carries an argument larger than that entire budget is not discovered by content.

  > **Correction (1.3.3).** The limit described immediately above was wrong as published. Because escalation required at least one opcode to parse, a pickle opening with a single literal larger than the *first 64KB read* completed no opcodes and was never re-read — so the threshold was roughly **64KB**, not the 16MB stated here. Fixed in 1.3.3; the 16MB ceiling is now the real one.

### New formats scanned

- **joblib, dill, NumPy object arrays and bare pickles are now scanned** — `.pkl`, `.pickle`, `.joblib`, `.dill`, `.npy`, `.npz`. These are the everyday serialization formats of scikit-learn and scientific Python, and every one of them is a pickle stream underneath, carrying exactly the arbitrary-code-execution risk of a `.pt`. Until now a directory of malicious files in all five formats reported "No AI models found" and exited `0`. `.pkl` is the sharpest case: the README has always documented `aisbom scan model.pkl --strict`, and that command scanned nothing.
- **joblib's compression is opened, whichever codec it chose** — zlib, gzip, bz2, lzma/xz, and the legacy `ZF` container — all with the standard library. `lz4` and `zstd` have no stdlib decompressor and are **named but not opened** (`MEDIUM (Unscanned Container: lz4)`), on the same reasoning as 7z containers: a native dependency would land in every install and every standalone binary. No runtime dependency is added for any of this — joblib, dill and numpy are not imported by the scanner.
- **dill's code-reconstruction globals are flagged.** A dill'd function or lambda is a marshalled code object rebuilt on load — the same construct that makes a Keras `Lambda` layer an execution vector. `_create_function`, `_create_code`, `_import_module` and `_get_attr` are CRITICAL. dill's type and array helpers are deliberately *not* flagged, so a `.dill` holding only data still scans clean.

### Pickle detection

- **A raw array block no longer ends the scan.** joblib writes its pickle up to an array, dumps the raw buffer inline, then resumes pickling — which stopped an opcode disassembly roughly 226 bytes into a 552-byte file while the payload sat at byte 516, and reported nothing. Because every real model carries weights, "after the first array" is where a payload naturally goes. Bytes the structural walk cannot reach now get a second pass that recovers globals directly. It reads bytes rather than structure, so it recognises known sinks only: it adds no unrecognized-import findings in strict mode, and it cannot judge a dual-use constructor.
- **A `.npy` header no longer decides whether to look.** `descr` is attacker-supplied, so a pickle behind a header claiming `'<f8'` would have been a one-line evasion. The data section is disassembled whatever the header says. An array of ordinary numbers with no pickle in it reports `LOW`, not "pickle present".
- **`STACK_GLOBAL` operands arriving from the pickle memo are now resolved correctly.** Either operand can reach the stack via `BINGET` rather than a literal, which a real joblib file does routinely. Reading only the literals resolved `numpy.dtype` as `dtype.dtype` — a false positive in strict mode on every ordinary joblib model, and, on other shapes, a dangerous global resolving to a module name matching nothing.
- **`.npz` members are read even when the archive fights back.** A tampered CRC or header name goes through the same raw local-header read the PyTorch path already used, because numpy's reader does not verify what `ZipFile.open` verifies.
- **No scan limit ends in a clean verdict.** Four bounds apply to these formats — the file-read budget, the `.npz` member count, the decompressor's output cap, and the disassembler's stream budget. Each leaves bytes unexamined, so each now reports `MEDIUM (Pickle Scan Incomplete)` instead of passing off a prefix as the whole file: a pickle can carry a large `BINBYTES` value ahead of its payload, and 512 benign arrays can precede a malicious one. A real finding still outranks the marker.

### Fixed

- **`hf://` scans now resolve the new formats.** The Hugging Face resolver filters the file list before dispatch runs, so a repo containing a `.joblib`, `.pkl`, `.dill`, `.npy` or `.npz` model would have returned no target for it. The resolver's extension list is now derived from the scanner's own dispatch sets rather than restated, so the two cannot drift again.
- **The decompression budget now follows the read budget.** It came from a default argument, which binds once at import — so a remote scan that fetched 2 MB could expand 16 MB, and the remote limit was unreachable.

## 1.3.1 — 2026-08-16

> **Exit-code change.** Two cases that previously exited `0` now exit non-zero. Neither was scanning anything before, so no working pipeline is affected — but a pipeline that was silently green on a bad path will now fail, which is the point. See the first two entries.

- **Scanning a single model file works.** `aisbom scan model.pt` — the form this README documents for `--strict` and `--lint` — discovered nothing and exited `0`, because local discovery only ever enumerated the *contents of a directory*. A malicious file named directly on the command line reported "No AI models found" and passed clean, while the same file scanned via its parent directory was correctly CRITICAL. Single files are now first-class targets for every supported format, and a file gets the same verdict whichever way it is reached.
- **An unusable scan target now fails instead of passing.** A path that does not exist (or a broken symlink, or a named file no scanner can read) previously produced an empty SBOM and exit `0` — indistinguishable from a genuinely clean repo, so a typo'd path in CI turned the gate green permanently. These now report what went wrong and exit `1`. `--no-fail-on-risk` does not suppress it: that flag governs risk findings, not a broken target. An empty directory is still a clean scan and still exits `0`.

- **The bypass scorecard now publishes why each uncaught case is uncaught.** Cases that are not fully caught carry a `limitation` note, rendered into `docs/bypass-scorecard.md` alongside the verdict: what AIsbom actually reports, why that is the wrong reason, and what closing the gap would take. No case's `expected` verdict changes — every evasion technique in the corpus remains one a correct scanner should catch, so the gate keeps counting all three against us. The note explains a gap; it never excuses one.

- Dependency bumps: `typer` 0.27.1, `cyclonedx-python-lib` 11.11.1, `packaging` 26.3, and `pyinstaller` 6.22.0 (build-only). CycloneDX and SPDX output are byte-for-byte unchanged, and the bypass scorecard holds at 8/11.

## 1.3.0 — 2026-08-15

### New formats scanned

- **Keras models (`.keras`, `.h5`, `.hdf5`) are now scanned.** A `Lambda` layer stores an arbitrary Python callable in the model config as a base64-encoded marshalled code object, and `load_model` runs it — so the config is an execution vector in the same way a pickle stream is. `Lambda` layers and embedded code objects are flagged CRITICAL. The payload is identified from its header bytes and **never unmarshalled**, and a truncated or corrupted container is still scanned rather than skipped. Both containers Keras writes are handled: the `.keras` zip and legacy HDF5. No HDF5 library is added to the install.
- **ONNX models (`.onnx`) are now scanned.** The protobuf is walked directly — no ONNX runtime is imported and the graph is never executed. Alongside producer, opset, IR version and operator inventory, two signals are surfaced: operators from a non-standard domain (which need a custom native op library at load time), and external-data paths that point outside the model directory, which turn `load_model` into an arbitrary-file read. Subgraphs carried by `If`, `Loop` and `Scan` are walked too.
- **GGUF chat templates are now checked.** The embedded Jinja `chat_template` is extracted into the SBOM component and analysed statically for sandbox-escape constructs. The template is **never rendered** — rendering it is the vulnerability.

### Pickle detection

- **Concatenated pickle streams are all scanned.** A legacy `torch.save` file hides its object behind several header pickles, so stopping at the first `STOP` meant never reaching the payload. There is a work limit on the walk, and a file that reaches it now reports `MEDIUM (Pickle Scan Incomplete)` rather than passing as clean — an unfinished scan is never reported as a clean one.
- **Non-standard containers are flagged.** Packing a model with 7z (or rar, xz…) instead of the ZIP PyTorch expects previously meant the archive was never opened. It is now reported as `CRITICAL (Non-Standard Container: …)`. The container is named, not unpacked — unpacking would put a native 7z dependency into every install and every standalone binary.
- **Broken and truncated pickle streams are scanned rather than skipped.** The pickle VM executes sequentially, so a payload at the front of the stream runs before a corrupt tail is ever reached. Damaging a file is no longer a way to hide one.
- **Files are disassembled before their type is decided.** A printable protocol-0 pickle could previously pass as a text config file and be reported safe.
- **A ZIP member that cannot be read is no longer a clean bill** — it reports `MEDIUM (Unreadable Pickle Member)`, because a loader that does not verify integrity the way AIsbom does would still run it.
- **Indirect-execution gadgets are now detected in both scan modes** — `bdb.Bdb.run`, the asyncio gadget chain, and the import-mechanism primitives (`sys.modules`, `importlib`, `imp`, `runpy`, `pkgutil`, `builtins.__import__`). Strict mode now judges a global by its *resolved* module and attribute, so a submodule no longer inherits an allowlisted parent's trust.
- Hugging Face scans (`hf://…`) now list the Keras and ONNX extensions, so a repo containing a backdoored `.keras`, `.h5` or `.onnx` model is no longer resolved to zero artifacts.

### New command

- **`aisbom bypass-scorecard`** scans a corpus of publicly-documented scanner-evasion techniques — each reproduced as an inert, synthesized artifact — and reports what AIsbom catches in each scan mode. Nothing in the corpus is ever executed. `--check` is a release gate that fails if any case scores below its committed floor, and it now runs in CI on every push. Current state: **8 of 11 evasion cases caught**, up from 5 of 11.

## 1.2.1 — 2026-08-08

- SPDX export (`--format spdx`) now reports each model's real filename instead of labelling every artifact `unknown-model`, and its real format (`pickle` / `safetensors` / `gguf`) instead of `unknown`.
- SPDX packages now carry the SHA256 checksum of the scanned file. Remotely-scanned artifacts, whose bytes are never fully read, omit the field rather than asserting a placeholder.
- SPDX identifiers are now derived from file content instead of a process memory address, so scanning unchanged inputs twice produces identical documents and SPDX SBOMs can be diffed meaningfully in CI.
- SPDX documents now report the running CLI version in `creators` (previously hardcoded to `aisbom-cli-0.1.0`).
- Fixed `--format spdx` crashing on a `requirements.txt` that repeats a pin or uses a wildcard version (e.g. `torch>=2.0.*`), and on a scan that finds no models and no requirements. All three produced an invalid document and an unhandled traceback.
- CycloneDX output is byte-for-byte unchanged.

## 1.2.0 — 2026-06-11

- The hosted dashboard at <https://app.aisbom.io> is now generally available (previously private early access). The GitHub Action's optional `token` input posts each scan's SBOM to your inventory dashboard — get a per-repo token at <https://app.aisbom.io/connect>. See the README's "Hosted dashboard (optional)" and "Data flow & privacy" sections for exactly what is sent (and how to keep the Action purely local: just leave `token` unset).
- `action.yml`: the `platform-url` input now shows its default (`https://app.aisbom.io`) instead of resolving it internally; behavior is unchanged.

## 1.1.0 — 2026-06-05

- Scan private and gated Hugging Face models by setting `HF_TOKEN` / `HUGGING_FACE_HUB_TOKEN`; the token is sent only to `huggingface.co` and is never logged or included in telemetry.
- Remote fetch failures (auth, network, not found) now print a clear, status-aware message with no traceback and exit non-zero, instead of silently reporting zero artifacts.
- `cli_error` telemetry now includes an `http_status` bucket and a `token_present` boolean (never the token value).
- Add optional `token` / `platform-url` / `fail-on-platform-error` inputs for posting SBOM to an external dashboard (private early access).
- Action upload now includes the scanned branch/tag (`GITHUB_REF_NAME`) so the dashboard can attribute results to the right ref.
