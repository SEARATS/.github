# SEARATS overview

Generated 2026-12-18 13:58 UTC by [overview.yml](.github/workflows/overview.yml). Do not edit by hand.

## Repositories

| Repo | What | Last push | CI on main | Open PRs | Open issues | main |
|---|---|---|---|---|---|---|
| [RatsSeaPowerKeel](https://github.com/SEARATS/RatsSeaPowerKeel) | Keel: a mod loader for Sea Power that checks every mod against the running game build before starting it. | today | ⏳ running | [2](https://github.com/SEARATS/RatsSeaPowerKeel/pulls) | 5 | 🔒 PR |
| [sp-cli](https://github.com/SEARATS/sp-cli) | Command-line tools and local game bridge for Sea Power | today | – | [3](https://github.com/SEARATS/sp-cli/pulls) | 0 | ⚠️ none |
| [.github](https://github.com/SEARATS/.github) | R.A.T.S. org profile | today | – | 0 | 0 | ⚠️ none |
| [Sounding](https://github.com/SEARATS/Sounding) | Performance profiler for Sea Power mod authors and testers. | today | ✅ | 0 | 52 | ⚠️ none |
| [sp-ini](https://github.com/SEARATS/sp-ini) | Sea Power INI language server and VS Code extension for vanilla, local and Workshop content. | today | ✅ | [1](https://github.com/SEARATS/sp-ini/pulls) | 27 | ⚠️ none |
| [sp-controls](https://github.com/SEARATS/sp-controls) | Native UI controls and shared settings for Sea Power mods. | today | – | [1](https://github.com/SEARATS/sp-controls/pulls) | 0 | ⚠️ none |
| [sp-method-history](https://github.com/SEARATS/sp-method-history) | Sea Power method-history snapshots (signatures and IL hashes per game build) used by R.A.T.S. Keel. | today | – | 0 | 0 | ⚠️ none |
| [sp-media](https://github.com/SEARATS/sp-media) | Pictures for all SEARATS repositories: screenshots, GIFs, Workshop images and banners. | today | – | 0 | 0 | ⚠️ none |
| [sp-flotilla](https://github.com/SEARATS/sp-flotilla) | R.A.T.S. Flotilla: several Sea Power installs side by side, each with its own mods, settings and saves | today | – | [1](https://github.com/SEARATS/sp-flotilla/pulls) | 0 | ⚠️ none |
| [lodhash](https://github.com/SEARATS/lodhash) | Compact, decodable 3D previews for triangle meshes. | today | – | [1](https://github.com/SEARATS/lodhash/pulls) | 0 | ⚠️ none |
| [sp-testrig](https://github.com/SEARATS/sp-testrig) | R.A.T.S. Test Rig: the same Sea Power test setup on every tester PC (Windows Hyper-V VM, Linux Proton) | 9 d | – | 0 | 0 | ⚠️ none |
| [sp-internals](https://github.com/SEARATS/sp-internals) | Generated C# bindings for Sea Power, Noesis, and other managed mod internals. | 21 d | – | [1](https://github.com/SEARATS/sp-internals/pulls) | 0 | ⚠️ none |

🤖 Dependabot · 🔒 PR: changes to main need a pull request · ⚠️ none: anyone with write access can push to main

## Submodule pins

How far each pin is behind the main branch of the repository it points to. ⚠️ from 10 commits. ⛔ not on main: the pinned commit is on no branch any more (history rewritten), so a fresh clone may fail to fetch it: move the pin.

| Repo | Submodule | Points to | Pin | Behind main |
|---|---|---|---|---|
| RatsSeaPowerKeel | `external/sp-method-history` | [SEARATS/sp-method-history](https://github.com/SEARATS/sp-method-history) | [`526faea`](https://github.com/SEARATS/sp-method-history/commit/526faead5e025690eddb701dc06383ef79f7d511) | ✅ 0 |
| sp-cli | `external/sp-controls` | [SEARATS/sp-controls](https://github.com/SEARATS/sp-controls) | [`0f6023a`](https://github.com/SEARATS/sp-controls/commit/0f6023a94946b06975661acc7cef137fe42b3b45) | ⛔ not on main |
| sp-cli | `external/sp-internals` | [SEARATS/sp-internals](https://github.com/SEARATS/sp-internals) | [`21cd804`](https://github.com/SEARATS/sp-internals/commit/21cd804681084e484e4c4413f91f3542406d65ab) | ✅ 0 |
| sp-ini | `external/crimean-tom` | [agm-114/crimean-tom](https://github.com/agm-114/crimean-tom) | [`9ae1b89`](https://github.com/agm-114/crimean-tom/commit/9ae1b89850f2f50512a0fd652827cf7bc3a456ab) | ✅ 0 |
| sp-ini | `external/sp-controls` | [SEARATS/sp-controls](https://github.com/SEARATS/sp-controls) | [`edb6bae`](https://github.com/SEARATS/sp-controls/commit/edb6bae96c9d80217f19e99d8841344fdf23b9b5) | ⛔ not on main |
| sp-ini | `external/sp-cli` | [SEARATS/sp-cli](https://github.com/SEARATS/sp-cli) | [`9bc4cee`](https://github.com/SEARATS/sp-cli/commit/9bc4ceef74fc4d1b17efb30db2dd919b536364ec) | ✅ 0 |
| sp-controls | `external/sp-internals` | [SEARATS/sp-internals](https://github.com/SEARATS/sp-internals) | [`21cd804`](https://github.com/SEARATS/sp-internals/commit/21cd804681084e484e4c4413f91f3542406d65ab) | ✅ 0 |

## Who includes whom

```mermaid
graph LR
  RatsSeaPowerKeel["RatsSeaPowerKeel"] --> sp_method_history["sp-method-history"]
  sp_cli["sp-cli"] --> sp_controls["sp-controls"]
  sp_cli["sp-cli"] --> sp_internals["sp-internals"]
  sp_ini["sp-ini"] --> agm_114_crimean_tom["agm-114/crimean-tom"]
  sp_ini["sp-ini"] --> sp_controls["sp-controls"]
  sp_ini["sp-ini"] --> sp_cli["sp-cli"]
  sp_controls["sp-controls"] --> sp_internals["sp-internals"]
```
