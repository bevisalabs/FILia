# Contributing

FILia is the main project of three repositories (FILia, FILia-detect, filia-detect-train). Its
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [TESTING.md](TESTING.md) and
[docs/ROADMAP.md](docs/ROADMAP.md) cover all three; open points go into the roadmap here.

## Licence and contributor agreement

FILia is licensed under AGPL-3.0-or-later ([LICENSE](LICENSE)). The owner plans to also license
it under other terms (dual licensing, for example for a hosted media-analysis service). Every
contributor other than the owner must therefore agree to the
[Individual Contributor License Agreement](CLA.md) first (one line in the first pull request, see
the end of CLA.md). The agreement is a draft that still needs legal review; until then, outside
contributions are not merged.

## Before a pull request

* Read [AGENTS.md](AGENTS.md): its rules (offline, no third-party models, no size limits, never
  skip archives, Linux-only sandbox) apply to people too.
* Run the standard suite (TESTING.md part A) and the parts your change touches.
* Pull requests go against `dev`.
