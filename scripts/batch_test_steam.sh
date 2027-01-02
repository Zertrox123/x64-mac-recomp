#!/usr/bin/env bash
set -euo pipefail

# Batch-downloads (via your own Steam auth), pre-flight audits, recompiles,
# smoke-launches, screenshots, and cleans up Windows-only Steam games while
# staying above a free-disk-space threshold.

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STEAM_CONTENT="$HOME/Library/Application Support/Steam/Steam.AppBundle/Steam/Contents/MacOS/steamapps/content"
WORK_ROOT="${WORK_ROOT:-$HOME/Downloads/x64_batch}"
MIN_FREE_GB=15
RUN_SECS=25
KEEP_FILES=0
FREE_ONLY=0
DRY_RUN=0
STEAM_USER=""
CUSTOM_APPS=""

# Format: appid|name|tier (all verified win=True, mac=False via Steam Store API)
GAMES=(
  "1721470|Poppy Playtime|free"
  "2551020|One-armed robber|free"
  "2709570|Supermarket Together|free"
  "2420510|HoloCure - Save the Fans!|free"
  "1671340|Fears to Fathom - Home Alone|free"
  "1568400|Sheepy: A Short Adventure|free"
  "1301720|Escape Room - Der kranke Kollege|free"
  "2923300|Banana|free"
  "1468260|Leaf Blower Revolution|free"
  "714070|Entropy : Zero|free"
  "1583720|Entropy : Zero 2|free"
  "1902490|Aperture Desk Job|free"
  "630|Alien Swarm|free"
  "563560|Alien Swarm: Reactive Drop|free"
  "224260|No More Room in Hell|free"
  "265630|Fistful of Frags|free"
  "223710|Cry of Fear|free"
  "225840|Sven Co-op|free"
  "3527290|PEAK|owned"
  "945360|Among Us|owned"
  "2881650|Content Warning|paid"
  "1229490|ULTRAKILL|paid"
  "2475490|Mouthwashing|paid"
  "2527500|MiSide|paid"
  "1846170|Iron Lung|paid"
  "753640|Outer Wilds|paid"
  "632360|Risk of Rain 2|paid"
  "242760|The Forest|paid"
  "1326470|Sons Of The Forest|paid"
  "1118200|People Playground|paid"
  "1987080|Inside the Backrooms|paid"
  "1621690|Core Keeper|paid"
  "648800|Raft|paid"
  "1290000|PowerWash Simulator|paid"
  "1366540|Dyson Sphere Program|paid"
  "261570|Ori and the Blind Forest|paid"
  "1057090|Ori and the Will of the Wisps|paid"
  "548430|Deep Rock Galactic|paid"
  "1943950|Escape the Backrooms|paid"
  "2567870|Chained Together|paid"
  "2141730|Backrooms: Escape Together|paid"
  "526870|Satisfactory|paid"
  "550|Left 4 Dead 2|paid"
  "362890|Black Mesa|paid"
  "220|Half-Life 2|paid"
  "380|Half-Life 2: Episode One|paid"
  "420|Half-Life 2: Episode Two|paid"
  "240|Counter-Strike: Source|paid"
  "881100|Noita|paid"
  "2231450|Pizza Tower|paid"
  "1782120|ZERO Sievert|paid"
  "1167630|Teardown|paid"
  "22380|Fallout: New Vegas|paid"
  "205100|Dishonored|paid"
  "448510|Overcooked|paid"
  "1509960|PICO PARK|paid"
  "4000|Garry's Mod|paid"
  "300|Day of Defeat: Source|paid"
  "500|Left 4 Dead|paid"
  "311690|Enter the Gungeon|paid"
  "1623730|Palworld|paid"
  "233860|Kenshi|paid"
  "387990|Scrap Mechanic|paid"
  "244850|Space Engineers|paid"
  "254700|Resident Evil 4 (2005)|paid"
  "22370|Fallout 3: GOTY|paid"
  "489830|Skyrim Special Edition|paid"
  "377160|Fallout 4|paid"
  "292030|The Witcher 3|paid"
  "335300|DARK SOULS II: SotFS|paid"
  "374320|DARK SOULS III|paid"
  "1119730|Ranch Simulator|paid"
  "1476970|IdleOn|free"
  "1284410|GWENT: The Witcher Card Game|free"
  "1600530|3D Aim Trainer|free"
  "1456200|Initial Drift Online|paid"
)

usage() {
  cat <<EOF
Usage: $0 [options]

Options:
  --work-root PATH    Temp downloads, builds, and results dir (default: $WORK_ROOT)
  --min-free-gb N     Stop/skip before disk free drops below N GiB (default: $MIN_FREE_GB)
  --run-secs N        Seconds to keep each recompiled game running (default: $RUN_SECS)
  --user NAME         Steam username for depotdownloader (-remember-password).
                      If omitted, uses -qr -remember-password (scan once on Steam Mobile).
  --free-only         Only run the free-to-play games
  --apps "ID1 ID2"    Only run these AppIDs (space-separated)
  --keep              Keep downloaded depots and build dirs after testing
  --dry-run           Print plan and free disk check without downloading/building
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --work-root) WORK_ROOT="$2"; shift 2 ;;
    --min-free-gb) MIN_FREE_GB="$2"; shift 2 ;;
    --run-secs) RUN_SECS="$2"; shift 2 ;;
    --user) STEAM_USER="$2"; shift 2 ;;
    --free-only) FREE_ONLY=1; shift ;;
    --apps) CUSTOM_APPS=" $2 "; shift 2 ;;
    --keep) KEEP_FILES=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

RESULTS_DIR="$WORK_ROOT/results"
RESULTS_TSV="$RESULTS_DIR/results.tsv"
DL_ROOT="$WORK_ROOT/dl"
BUILD_ROOT="$WORK_ROOT/build"
mkdir -p "$RESULTS_DIR" "$DL_ROOT" "$BUILD_ROOT"
[[ -f "$RESULTS_TSV" ]] || printf "appid\tname\tstatus\tfree_gb\texe\tnotes\n" > "$RESULTS_TSV"

free_gb() {
  df -Pk "$WORK_ROOT" | awk 'NR==2 {print int($4/1048576)}'
}

record() {
  printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$1" "$2" "$3" "$(free_gb)" "$4" "$5" >> "$RESULTS_TSV"
  echo "[$3] $2 ($1) — $5 (free: $(free_gb) GiB)"
}

find_main_exe() {
  # Prefer largest non-helper .exe within depth 3.
  find "$1" -maxdepth 3 -type f -iname '*.exe' \
    ! -iname '*UnityCrashHandler*' \
    ! -iname '*CrashReport*' \
    ! -iname '*DXSETUP*' \
    ! -iname '*vc_redist*' \
    ! -iname '*vcredist*' \
    ! -iname '*UEPrereq*' \
    ! -iname '*unins*' \
    ! -iname '*setup*' \
    -exec stat -f '%z %N' {} + 2>/dev/null \
    | sort -rn | head -n 1 | cut -d' ' -f2-
}

cleanup_app() {
  local bdir="$1" dldir="$2" is_downloaded="$3"
  if [[ "$KEEP_FILES" -eq 1 ]]; then return 0; fi
  rm -rf "$bdir"
  if [[ "$is_downloaded" -eq 1 ]]; then rm -rf "$dldir"; fi
  return 0
}

if [[ "$DRY_RUN" -eq 0 ]]; then
  command -v depotdownloader >/dev/null || { echo "Missing depotdownloader (brew install depotdownloader)" >&2; exit 1; }
  command -v python3 >/dev/null || { echo "Missing python3" >&2; exit 1; }
fi

echo "Work root: $WORK_ROOT (free: $(free_gb) GiB, min: ${MIN_FREE_GB} GiB)"
echo "Results:   $RESULTS_TSV"

queue=()
if [[ -n "$CUSTOM_APPS" ]]; then
  for id in $CUSTOM_APPS; do
    match=""
    for entry in "${GAMES[@]}"; do
      IFS='|' read -r appid name tier <<< "$entry"
      if [[ "$appid" == "$id" ]]; then match="$entry"; break; fi
    done
    queue+=("${match:-$id|App $id|custom}")
  done
else
  queue=("${GAMES[@]}")
fi

for entry in "${queue[@]}"; do
  IFS='|' read -r appid name tier <<< "$entry"

  if [[ "$FREE_ONLY" -eq 1 && "$tier" != "free" ]]; then
    continue
  fi
  if awk -F'\t' -v id="$appid" 'NR>1 && $1==id {found=1} END{exit !found}' "$RESULTS_TSV"; then
    echo "[SKIP] $name ($appid) — already in results.tsv"
    continue
  fi

  local_steam_dir="$STEAM_CONTENT/app_$appid"
  dl_dir="$DL_ROOT/$appid"
  build_dir="$BUILD_ROOT/$appid"
  is_downloaded=0
  src_dir=""

  if [[ -d "$local_steam_dir" ]] && [[ -n "$(find_main_exe "$local_steam_dir" || true)" ]]; then
    src_dir="$local_steam_dir"
  elif [[ -d "$dl_dir" ]] && [[ -n "$(find_main_exe "$dl_dir" || true)" ]]; then
    src_dir="$dl_dir"
    is_downloaded=1
  fi

  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY] $appid | $name | $tier | src=${src_dir:-download} | free=$(free_gb)G"
    continue
  fi

  if [[ -z "$src_dir" ]]; then
    if [[ "$(free_gb)" -lt "$MIN_FREE_GB" ]]; then
      record "$appid" "$name" "SKIP_DISK" "-" "free < ${MIN_FREE_GB} GiB before download"
      continue
    fi
    echo "==> Downloading $name ($appid)..."
    mkdir -p "$dl_dir"
    dd_args=(-app "$appid" -os windows -remember-password -max-downloads 8 -dir "$dl_dir")
    if [[ -n "$STEAM_USER" ]]; then
      dd_args+=(-username "$STEAM_USER")
    else
      dd_args+=(-qr)
    fi
    dl_log="$RESULTS_DIR/${appid}_dl.log"
    dl_rc=0
    depotdownloader "${dd_args[@]}" 2>&1 | tee "$dl_log" || dl_rc=$?
    if grep -qiE 'not available from this account|no license|no subscription|insufficient privileges' "$dl_log" 2>/dev/null; then
      record "$appid" "$name" "NO_LICENSE" "-" "missing Steam license (skipped)"
      rm -rf "$dl_dir"
      continue
    fi
    if [[ "$dl_rc" -ne 0 ]]; then
      record "$appid" "$name" "DL_FAIL" "-" "rc=$dl_rc (see ${appid}_dl.log)"
      rm -rf "$dl_dir"
      continue
    fi
    src_dir="$dl_dir"
    is_downloaded=1
  fi

  exe="$(find_main_exe "$src_dir" || true)"
  if [[ -z "$exe" ]]; then
    record "$appid" "$name" "NO_EXE" "-" "no usable .exe found"
    cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
    continue
  fi

  # Pre-flight DRM / anti-cheat scan (never bypasses DRM)
  pf_log="$RESULTS_DIR/${appid}_preflight.log"
  if ! python3 "$REPO_ROOT/tools/audit_pe64.py" --preflight "$exe" > "$pf_log" 2>&1; then
    reason="$(grep -m1 'BLOCKER' "$pf_log" || tail -n 1 "$pf_log")"
    record "$appid" "$name" "BLOCKED" "$(basename "$exe")" "${reason//$'\t'/ }"
    cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
    continue
  fi

  # Require room for lifted C shards + staged game data
  if [[ "$(free_gb)" -lt "$MIN_FREE_GB" ]]; then
    record "$appid" "$name" "SKIP_DISK" "$(basename "$exe")" "free < ${MIN_FREE_GB} GiB before build"
    cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
    continue
  fi

  # Recompile (no DMG to save disk/time)
  build_log="$RESULTS_DIR/${appid}_build.log"
  if ! python3 "$REPO_ROOT/tools/recomp_exe.py" --no-dmg --work-dir "$build_dir" "$exe" > "$build_log" 2>&1; then
    reason="$(tail -n 1 "$build_log")"
    record "$appid" "$name" "BUILD_FAIL" "$(basename "$exe")" "${reason//$'\t'/ }"
    cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
    continue
  fi

  run_sh="$build_dir/run.sh"
  if [[ ! -x "$run_sh" ]]; then
    record "$appid" "$name" "BUILD_FAIL" "$(basename "$exe")" "missing run.sh"
    cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
    continue
  fi

  # Smoke-launch and capture a screenshot if still alive after RUN_SECS
  run_log="$RESULTS_DIR/${appid}_run.log"
  run_args=()
  exe_dir="$(dirname "$exe")"
  exe_stem="$(basename "$exe" .exe)"
  [[ -d "$exe_dir/${exe_stem}_Data" ]] && run_args+=(-screen-fullscreen 0 -logFile -)
  ppm="$RESULTS_DIR/${appid}.ppm"
  jpg="$RESULTS_DIR/${appid}.jpg"
  rm -f "$ppm" "$jpg"
  ELF64_DUMP_FRAME="$ppm" "$run_sh" "${run_args[@]}" > "$run_log" 2>&1 &
  pid=$!
  alive=1
  for ((i=0; i<RUN_SECS; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
      alive=0
      break
    fi
    sleep 1
  done

  if [[ "$alive" -eq 1 ]]; then
    if [[ -f "$ppm" ]]; then
      sips -s format jpeg -s formatOptions 82 -Z 1600 "$ppm" --out "$jpg" >/dev/null 2>&1 || true
      rm -f "$ppm"
    else
      png="$RESULTS_DIR/${appid}.png"
      if screencapture -x "$png" 2>/dev/null && [[ -f "$png" ]]; then
        sips -s format jpeg -s formatOptions 82 -Z 1600 "$png" --out "$jpg" >/dev/null 2>&1 || true
        rm -f "$png"
      fi
    fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    record "$appid" "$name" "ALIVE" "$(basename "$exe")" "ran ${RUN_SECS}s (see ${appid}.jpg/${appid}_run.log)"
  else
    rm -f "$ppm"
    rc=0
    wait "$pid" 2>/dev/null || rc=$?
    record "$appid" "$name" "CRASHED" "$(basename "$exe")" "exited early rc=$rc (see ${appid}_run.log)"
  fi

  cleanup_app "$build_dir" "$dl_dir" "$is_downloaded"
done

echo ""
echo "=== Summary ($RESULTS_TSV) ==="
awk -F'\t' 'NR>1 {c[$3]++} END {for (k in c) printf "  %-12s %d\n", k, c[k]}' "$RESULTS_TSV" | sort
