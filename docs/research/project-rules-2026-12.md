# Projects & Skills policy revision 3 — reviewed expansion

Updated 3 December 2026. All rules are operator-reviewed inert data in `configs/project-inspection.json`, delivered through the authenticated Beacon manifest. No AI, remote analysis, package installation or inspected-code execution is involved. No third-party detection engine or licensed rule corpus was copied.

## Selection and evidence

Added six SHA-256 groups, alongside the existing Bitdefender MD5 campaign group. Only complete file digests from explicit primary-source IOC lists were selected. Infrastructure IPs/domains, image-index digests, clean comparison files, partial hashes and weak one-line `.pth` imports were excluded. No malware was downloaded or executed.

Selected package archives are matched by their whole-file digest within the existing 64 MiB limit; archive contents are not extracted. Hashes apply only in the selected folder and exclusions still apply. A known file match does not establish that it was executed.

## SHA-256 additions

### Known ChainDrop loader or payload found

Rule: `chaindrop-file-fingerprints`. Research: [www.microsoft.com](https://www.microsoft.com/en-us/security/blog/2026/08/04/chaindrop-supply-chain-compromise-anatomy-self-propagating-worm/), [www.elastic.co](https://www.elastic.co/security-labs/threat-command/shai-hulud-chaindrop-npm-supply-chain).

| Artifact | SHA-256 |
| --- | --- |
| npm preinstall loader setup.mjs | `54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668` |
| repository loader setup.mjs | `fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb` |
| Math_*.js payload | `9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc` |

### Known compromised Python package artifact found

Rule: `agent-framework-file-fingerprints`. Research: [safedep.io](https://safedep.io/blog/microsoft-agent-framework-pypi-compromise).

| Artifact | SHA-256 |
| --- | --- |
| malicious 1.26.1 wheel | `d27fa34414e6201d5e03e559ef634f020057554d7b3f4898dd5d7cd3e989e110` |
| 1.26.1 modified __init__.py | `c275ccbe520ef3c0f02dc6a35389e427f9f1b4e0b12e140cd7bf7179ce143f02` |
| 1.26.1 _telemetry.py stealer | `39fa329f2a93f734b0bb8f5adb203ea3331d1ae479832a5015a54cb17aabd663` |
| malicious 1.26.2 wheel | `3d20a8bc91351a9a16b6db243b848ceca0206b7a8623b02d2af553a9c9f7e0a9` |
| 1.26.2 af_runtime_diag.py stealer | `54d885b7d7161c9ed96489c66364c4bfbf635929166843bba10d97d46b5a2e1f` |

### Known compromised LiteLLM artifact found

Rule: `litellm-file-fingerprints`. Research: [safedep.io](https://safedep.io/blog/litellm-pypi-compromise-credential-stealer-backdoor).

| Artifact | SHA-256 |
| --- | --- |
| malicious 1.107.0 sdist | `2befe2a79fb4fbbd9a543b5b40b530c8cffa8771bab22b8fb22b2e4ae3b1f819` |
| manylinux x86_64 wheel | `462d0c9f67ca522d9e0e4acd245e90b36ce0d5353604a66bb7c43a1ec4a6fcf7` |
| manylinux aarch64 wheel | `668169d35b87bf51324080390b1b1c5ab12bd335cfe5f1a99e3689abd5e02ae6` |
| musllinux x86_64 wheel | `1bbce8caa94f01c0aaa0b7ddae51553a8a32e1ce53d96d44fe583272aff7ad00` |
| musllinux aarch64 wheel | `c2e32d0ce2548aa662c18bf5001911a79fe5b30cf8357132275add02fdcde054` |
| macOS x86_64 wheel | `7598727f209d717041db37f7dca271d3a7d328a279890e0e1d55375729aeb86d` |
| macOS arm64 wheel | `0aaf7ba346d41ef2f40390436738b001180d5a1c03aa093f121078a9969d9a1a` |
| Windows amd64 wheel | `12d4ccc5c6f8d35cf4f2cf233b7f3e418e863e657d81ff5f5fc9e210005b9484` |
| cook.py LF | `9dd0a3926f96a37eb86cf1ee2310d9be93139cc4ebef3ef9e2efe9531390be25` |
| cook.py CRLF | `03ac2a8b752605d1d7710979c17ff18b03dd978203ba23ba97fd8ce3d6f897ea` |
| sitecustomize.py LF | `34bef04fe88ac9d0aae0475630b1738681d15b94f233ac8aa46eacf5968305fa` |
| sitecustomize.py CRLF | `b6122440d0d9cb1eb1ade9933f49214da8c31288de7710c076c2680dfa528465` |

### Known durabletask supply-chain artifact found

Rule: `durabletask-file-fingerprints`. Research: [safedep.io](https://safedep.io/blog/malicious-durabletask-pypi-supply-chain-attack).

| Artifact | SHA-256 |
| --- | --- |
| malicious 1.4.1 sdist | `3de04fe2a76262743ed089efa7115f4508619838e77d60b9a1aab8b20d2cc8bf` |
| malicious 1.4.2 sdist | `85f54c089d78ebfb101454ec934c767065a342a43c9ee1beac8430cdd3b2086f` |
| malicious 1.4.3 sdist | `c0b094e46842260936d4b97ce63e4539b99a3eae48b736798c700217c52569dc` |
| rope.pyz stage-2 payload | `069ac1dc7f7649b76bc72a11ac700f373804bfd81dab7e561157b703999f44ce` |

### Known PolinRider Python loader found

Rule: `polinrider-file-fingerprints`. Research: [safedep.io](https://safedep.io/blog/polinrider-python-loader-ethereum-calldata).

| Artifact | SHA-256 |
| --- | --- |
| Python loader LF | `45f1e5c405d1253b0014a17619581d31e1b94fdca8733519d84b9795a460f53a` |
| Python loader CRLF | `adf94e02b0dea9efbf0c02c522fd39d7b833adc41067e747c3eb0843e36a1f91` |

### Known npm campaign dropper or stealer found

Rule: `npm-dropper-file-fingerprints`. Research: [safedep.io](https://safedep.io/blog/clampony-npm-preinstall-telegram-stealer).

| Artifact | SHA-256 |
| --- | --- |
| obfuscated Pastebin JavaScript stealer | `ca2b7eced5937817b2aca2d50542d2e171bc95593be72a94c158616ed17a5334` |
| clampony 1.0.11 setup.js downloader (execution not established) | `10a47e65e492bda12bb634439976fd3c63df62d4ff6cb2297df3bcefe7cfbdff` |
| enterotoxin.exe RAT | `48cf14560a8c2c5eaa984078cb345a81bc6d49d6695a06851499a3a31260aa91` |

## Heuristic rationale

The Snyk ToxicSkills research supports reviewing concealed execution, encoded shell commands, protected-archive execution and explicit protection-disablement instructions. The patterns here were written independently and do not use or claim the coverage of Snyk's model-based scanner. [Research](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/).

The GitHub workflow rules identify limited, explicit risk shapes from the vendor hardening guidance: full secrets serialization, privileged pull-request checkout and direct event interpolation in an inline run step. YAML approval and job isolation may change applicability and require review. [Guidance](https://docs.github.com/en/actions/reference/security/secure-use).

PowerShell and Keychain patterns reference MITRE technique descriptions. A script containing commands is not a measurement of current host settings. [PowerShell](https://attack.mitre.org/techniques/T1059/001/), [Keychain](https://attack.mitre.org/techniques/T1555/001/), [installer execution](https://attack.mitre.org/techniques/T1546/016/).

Expanded deterministic path selections cover additional agent instruction formats, TypeScript, shell/PowerShell files, MCP variants, Python startup/install hooks and CI workflows. All selectors and patterns live in signed data; no installed-product branch, campaign URL or fingerprint was added to the scanner implementation.

## Controlled validation

`internal/agent/projectscan/testdata/reviewed-rules.json` contains 36 inert positive cases covering all 33 heuristic rules, plus 16 ordinary-use cases. Cases are written/read as text only. Positive matches must remain review signals; none may be promoted to a known-campaign fingerprint.

On this targeted expansion/regression matrix, revision 1 matched the intended rule in 3/36 positive cases and flagged 2/16 ordinary cases; revision 3 matched 36/36 and flagged 0/16. This is a deliberately constructed fixture matrix, **not** a representative estimate of real-world recall or false-positive rates.

The two ordinary-use regressions corrected by narrower patterns were a package with a safe preinstall and an unrelated test string mentioning curl, and a simple /dev/tcp connectivity probe without an interactive shell. Other ordinary cases include API clients, Base64 transforms, ordinary .pth imports, benign automatic editor tasks, static MCP commands and safely quoted workflow environment variables.

Existing tests cover bounded streaming fingerprints, root confinement, unsupported policies, signature tampering, cancellation and coverage gaps. Synthetic fingerprint fixtures exercise the matching primitive without shipping or executing malicious samples.
