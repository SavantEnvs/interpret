#!/usr/bin/env bash
#
# mayhem/build.sh — build the libebm fuzz harnesses (+ standalone reproducers) and upstream's own
# C API test suite (shared/libebm/tests -> libebm_test). Runs in the commit image as `mayhem` in /mayhem.
#
# Upstream's root build.sh compiles each libebm .cpp by hand into a shared library (and apt-installs
# compilers via sudo), so it is not usable here; this compiles the same source list (all
# shared/libebm/*.cpp, unzoned/*.cpp and the CPU compute zone compute/cpu_ebm/cpu_64.cpp — no
# AVX2/AVX512/CUDA zones) into two static libraries:
#   mayhem/build/fuzz/libebm.a  — $SANITIZER_FLAGS $DEBUG_FLAGS, for the harnesses. Built WITHOUT -DNDEBUG
#                                  (upstream's debug config, as in its CI's -debug_64 builds), so every
#                                  EBM_ASSERT stays live and aborts: a failed assert is a finding;
#   mayhem/build/test/libebm.a  — upstream's release flags (-O2 -DNDEBUG), for the test suite.
# Re-runnable and offline: no network, no dependencies beyond the base image's clang.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
S=shared/libebm
INC="-I$S/inc -I$S/unzoned -I$S/bridge -I$S -I$S/compute -I$S/compute/objectives -I$S/compute/metrics"
COMMON="-std=c++11 -DLIBEBM_EXPORTS -fno-math-errno -fno-trapping-math -ffp-contract=off -pthread"
SOURCES=$(ls $S/*.cpp $S/unzoned/*.cpp $S/compute/cpu_ebm/cpu_64.cpp)
OUT=mayhem/build

# build_lib <dir> <flags...>: compile every libebm source into <dir>/libebm.a
build_lib() {
  local dir="$1"; shift
  mkdir -p "$dir/obj"
  printf '%s\n' $SOURCES | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
    'f="$1"; shift; o="$0/obj/$(basename "$f" .cpp).o"; '"$CXX"' "$@" -c "$f" -o "$o"' \
    "$dir" {} $COMMON $INC "$@"
  rm -f "$dir/libebm.a"
  ar rcs "$dir/libebm.a" "$dir"/obj/*.o
}

# 1) the sanitized, instrumented library for the harnesses
# shellcheck disable=SC2086
build_lib "$OUT/fuzz" -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link

# 2) the harnesses: libFuzzer binary + standalone reproducer each
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
HARNESSES="fuzz_boosting fuzz_interaction fuzz_objective fuzz_dataset fuzz_purify fuzz_cut"
for h in $HARNESSES; do
  # shellcheck disable=SC2086
  $CXX -std=c++11 $SANITIZER_FLAGS $DEBUG_FLAGS -I$S/inc -Imayhem/harnesses -c "mayhem/harnesses/$h.cpp" \
      -o "$OUT/$h.o" -fsanitize=fuzzer-no-link
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/lsan_off.o" "$OUT/fuzz/libebm.a" \
      -pthread -lm -o "$SRC/$h"
  # shellcheck disable=SC2086
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/standalone_main.o" "$OUT/$h.o" "$OUT/lsan_off.o" "$OUT/fuzz/libebm.a" \
      -pthread -lm -o "$SRC/$h-standalone"
done

# 3) upstream's C API test suite, with its normal release flags
# shellcheck disable=SC2086
build_lib "$OUT/test" -O2 -DNDEBUG $COVERAGE_FLAGS
mkdir -p "$OUT/test/tobj"
printf '%s\n' $S/tests/*.cpp | xargs -P "$MAYHEM_JOBS" -I{} sh -c \
  'f="$1"; shift; '"$CXX"' "$@" -c "$f" -o "$0/tobj/$(basename "$f" .cpp).o"' \
  "$OUT/test" {} -std=c++11 -O2 -I$S/inc -I$S/tests $COVERAGE_FLAGS
# shellcheck disable=SC2086
$CXX $COVERAGE_FLAGS "$OUT"/test/tobj/*.o "$OUT/test/libebm.a" -pthread -lm -o "$OUT/libebm_test"
echo "build.sh: built $HARNESSES and $OUT/libebm_test"
