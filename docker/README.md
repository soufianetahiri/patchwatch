# PatchWatch container (CLI only)

`patchwatch:local` is the whole pipeline in one image: the Rust CLI, the Winbindex
metadata mirror, and Ghidra 12.2 + ghidriff 1.1.0 + pyghidra 3.2. No PatchWatch web
UI is served — the CVE search/selection/analysis UI lives in Asteroid.

```powershell
# build (from the patchwatch checkout)
docker build -t patchwatch:local .

# ingest, choosing the Windows release to pin the KB pick
docker run --rm -v D:/ai/OffensiveLab/patchwatch-data:/data patchwatch:local poll --n 1 --windows-version 24h2

# analyze an ingested CVE (writes /data/reports/<cve>/report.json|md)
docker run --rm -v D:/ai/OffensiveLab/patchwatch-data:/data patchwatch:local analyze CVE-2026-1234

# materialize the PoC workspace
docker run --rm -v D:/ai/OffensiveLab/patchwatch-data:/data patchwatch:local export-poc-context CVE-2026-1234
```

## LLM profile: supplied by Asteroid

The image has **no LLM profile of its own**. PatchWatch is a feature of Asteroid
(like the binary-analysis tab), so the Asteroid server resolves the active profile
(task chain or global default) and passes it in. PatchWatch always uses the same
model and endpoint as the rest of the task.

Precedence: **CLI flag > environment > `/app/config.yaml`**.

| Asteroid profile | `PATCHWATCH_LLM_API_STYLE` | `PATCHWATCH_LLM_BASE_URL` | key |
|---|---|---|---|
| Anthropic | `anthropic` | `https://api.anthropic.com` | `PATCHWATCH_LLM_API_KEY` |
| vLLM/SGLang/Speedy/qwen on the host engine | `openai` | `http://host.docker.internal:8094` (engine relay) | empty is fine |
| OpenAI-compatible gateway | `openai` | gateway root | its key |

```powershell
docker run --rm -v D:/ai/OffensiveLab/patchwatch-data:/data `
  -e PATCHWATCH_LLM_API_STYLE=openai `
  -e PATCHWATCH_LLM_BASE_URL=http://host.docker.internal:8094 `
  -e PATCHWATCH_LLM_MODEL=<served model name> `
  patchwatch:local analyze CVE-2026-1234
```

CLI equivalents exist for adapters that do not want to set env:
`--llm-api-style`, `--llm-base-url`, `--llm-model`. The key is only read from the
environment on purpose (no keys in argv).

## What the Asteroid adapter uses

- **Search/list/detail**: read `/data/patchwatch.db` (SQLite; `cves`, `cve_kbs`,
  `kb_files`, `cve_triage`, `diff_jobs`, `cve_synthesis`, `function_findings`).
  The same volume is mounted in the Asteroid container, read-only if preferred.
- **Actions**: run the CLI in this image (`poll`, `analyze`, `export-poc-context`).
- **Results**: `/data/reports/<cve>/report.json` (synthesis + function findings with
  `old_snippet`/`new_snippet`) and `report.md`; the DB rows back the interactive view.
- **Hint verification**: after diffing, the pipeline extracts the file names, dotted
  symbols and `::` names from the pending operator notes and checks each against the
  diff set (function names, changed code, changed strings) and the KB inventory. The
  verdicts (`found`, `not-diffed`, `absent`) are written to `hint_checks` and passed
  to synthesis and deep analysis as a "do not endorse an absent hint" block. The check
  is deterministic, so a hint that names a symbol the patch never touched is reported
  as absent instead of being echoed by the model. `not-diffed` is kept separate from
  `absent`: a binary whose Winbindex pair was skipped says nothing about the patch.
- **Winbindex**: the image serves a local mirror (`http://127.0.0.1:8088`) and uses
  it first. When a filename is missing or the mirror has no usable revision pair,
  `analyze` retries the public index at `https://winbindex.m417z.com`
  (`winbindex.fallback_base_url` in the config; empty disables it), then tries the
  x86 architecture before skipping the binary. Binaries are always downloaded from
  Microsoft's symbol server, never from the mirror.
- **C# decompilation**: `/usr/local/bin/ilspycmd` is a small .NET 10 CLI built against
  `ICSharpCode.Decompiler` 11.2 (the upstream 11.x apphost needs glibc 2.38, which
  Debian 12 does not provide). It accepts `-t Type` or a bare assembly and writes C#
  to stdout, which is what the Asteroid adapter calls.
- **Public context**: the integrating platform writes the `web_context` table  (`query`, `title`, `url`, `description`) after its web-search research stage. The
  pipeline reads it and appends it to every model prompt as an explicitly
  *unverified* block, so search hits can suggest terminology or an exploit angle but
  cannot be cited as evidence of the patch. The table is optional; a missing table
  means research has not run.

## Notes

- The Winbindex mirror inside the image is metadata only; the binaries it points to
  are downloaded from Microsoft's public symbol server, as Winbindex intends.
- Tier 2 KB enumeration (MSU / `expand.exe`) is Windows-only; on this Linux image
  Tier 1 (support-page CSV) handles current Patch Tuesdays. A KB with no CSV link
  fails with a clear `no_csv_link` error.
- No ports are published. Do not enable the `web` subcommand; that UI is intentionally
  not part of this integration.
