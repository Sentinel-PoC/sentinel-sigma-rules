# Upstream Notes — pySigma-Wazuh Backend Status

**OPS-574 research, 2026-05-12**

## Community Fork State

### Why no official backend?

The [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory/blob/main/pySigma-plugins-v1.json)
lists 34 backends as of 2026-05-12. **No Wazuh backend is listed.**

This was confirmed by:
1. Direct inspection of `pySigma-plugins-v1.json` — no Wazuh entry
2. PyPI search — `pySigma-backend-wazuh` does not exist on PyPI
3. GitHub search — 0 repositories matching `pysigma-backend-wazuh`

The researcher note in OPS-574 ("no official SigmaHQ backend exists; community fork is the only path")
is accurate.

### Community tools surveyed

| Tool | Stars | State | Notes |
|------|-------|-------|-------|
| [theflakes/sigma_to_wazuh](https://github.com/theflakes/sigma_to_wazuh) | 76 | **Deprecated** | Author moved to Go rewrite; Python version not maintained; OR logic acknowledged broken |
| [theflakes/StoW](https://github.com/theflakes/StoW) | 23 | **Skeleton PoC** | README says "Current state: reads in all Sigma rules" — conversion not implemented |

No production-ready community pySigma-backend-wazuh exists as of this writing.

## Approach Taken

This repository implements `pipeline/sigma2wazuh.py` — a custom conversion pipeline
using:

- **[pySigma 1.3.3](https://pypi.org/project/pySigma/1.3.3/)** for SIGMA YAML parsing and validation
- **[sigma-cli 3.0.2](https://pypi.org/project/sigma-cli/3.0.2/)** for `sigma check` linting
- Custom Wazuh XML generation (see `pipeline/sigma2wazuh.py`)

The converter handles:
- Field name translation via `pipeline/field_mappings.yaml`
- `contains`, `startswith`, `endswith`, `re` modifiers
- OR values (joined as PCRE alternation)
- AND conditions (multiple `<field>` elements)
- MITRE ATT&CK ID extraction from tags
- Wazuh rule group/level mapping

Known limitations (acknowledged, not bugs):
- Complex OR across different fields → may need multiple rule files
- Aggregation conditions (count, min, max) → skipped with warning
- Temporal correlations → not supported (Wazuh limitation)
- NOT conditions → commented in XML as informational

## Upgrade Cadence

1. **pySigma**: pin to `==1.3.3`; review quarterly for API changes in `sigma.collection`
2. **sigma-cli**: pin to `==3.0.2`; update only when `sigma check` output format changes
3. **sigma2wazuh.py**: update field_mappings.yaml when new Wazuh decoders added
4. **Community fork**: re-check `pySigma-plugin-directory` quarterly — if a Wazuh backend
   appears (official or community), evaluate migration

## If a pySigma-backend-wazuh Appears

To migrate:
```bash
pip install pySigma-backend-wazuh
sigma convert -t wazuh -p <pipeline> rules/
```

The existing `sigma2wazuh.py` should be kept as a fallback and the new backend
validated against the existing compiled output before replacing.
