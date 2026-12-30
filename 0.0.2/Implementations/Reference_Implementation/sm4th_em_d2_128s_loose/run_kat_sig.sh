#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

make NDEBUG=1 KAT_SIG
./KAT_SIG

algo="$(awk -F'"' '/#define[[:space:]]+ALGORITHM_INSTANCE/{print $2; exit}' sm4th_em_d2_128s_loose_AlgorithmInstance.h)"
kat_suffix=""
if [[ "${HASH:-ngcc}" == "shake128" ]]; then
  kat_suffix="_shake128"
fi
kat_txt="output/KAT_SIG_${algo}${kat_suffix}.txt"
if [[ ! -f "${kat_txt}" ]]; then
  echo "ERROR: ${kat_txt} not found" >&2
  exit 1
fi

echo "KAT saved to ${kat_txt}"
