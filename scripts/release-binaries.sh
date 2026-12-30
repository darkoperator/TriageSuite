#!/usr/bin/env bash
# What a release ships: sourced by build-release.sh and the installer build
# scripts, so there is one list. Paths are relative to the repository root.
# shellcheck disable=SC2034 # every variable here is read by the sourcing script

# The forensic tool crates + orchestrator -> binary names, pair by pair
# (StubTriage and AnyDeskTriage excluded: the latter's log format is still
# provisional/undocumented, see docs/tools/ and crates/anydesk-triage).
SUITE_PACKAGES=(
  jle-triage le-triage pe-triage rb-triage re-triage
  sbe-triage sqle-triage srume-triage sum-triage wxt-triage
  mft-triage evtx-triage amc-triage acc-triage lol-triage
  pca-triage rfc-triage
  srum-net-triage browser-triage iis-triage triage-orchestrator
)
SUITE_BINARIES=(
  JLETriage LETriage PETriage RBTriage RETriage
  SBETriage SQLETriage SrumETriage SumETriage WxTTriage
  MFTriage EvtxTriage AmcacheTriage AppCompatTriage LolTriage
  PcaTriage RecentFileCacheTriage
  SrumNetTriage BrowserTriage IISTriage TriageSuite
)

# OxideLens's command line, from the oxidelens/ workspace.
OXL_PACKAGE=oxl-cli
OXL_BINARY=oxidelens

# Shipped beside the binaries. The NOTICE is the license notice of the Sigma
# rules built into them. What README.md links to has to be here.
RELEASE_DOCS=(
  README.md
  triage.example.toml
  docs/INSTALL.md
  docs/DuckDB.md
  docs/WALKTHROUGH.md
  docs/media
  docs/tools
  skills
  LICENSE
  THIRD_PARTY_NOTICES.md
  LICENSES
  crates/triage-sigma/NOTICE
)

# stage_release_docs <dir>: copy RELEASE_DOCS into <dir>. What is in docs/ stays
# in docs/, so that links between the pages work; the rest goes to the top. Run
# from the repository root.
stage_release_docs() {
  local doc
  mkdir -p "$1/docs"
  for doc in "${RELEASE_DOCS[@]}"; do
    case "$doc" in
      docs/* | skills | LICENSES) cp -R "$doc" "$1/$doc" ;;
      *) cp "$doc" "$1/" ;;
    esac
  done
  # Running the skills' scripts leaves these, with paths of this machine in them.
  find "$1/skills" -type d -name __pycache__ -prune -exec rm -rf {} +
}
