#!/usr/bin/env bash
#
# exhaustive setfclass / getfclass tests   –  v4.2
#  * checks class before & after each illegal-value attempt *
#
set -euo pipefail
IFS=$'\n\t'

SETFCLASS=/home/compsec/ex3/setfclass
GETFCLASS=/home/compsec/ex3/getfclass

grn=$'\e[1;32m'; red=$'\e[1;31m'; rst=$'\e[0m'
pass(){ printf '%sPASS%s  %s\n' "$grn" "$rst" "$*"; }
fail(){ printf '%sFAIL%s  %s\n' "$red" "$rst" "$*"; exit 1; }
assert_eq(){ [[ "$1" == "$2" ]] || fail "$3 (exp $1 got $2)"; }

[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
[[ -x $SETFCLASS && -x $GETFCLASS ]] \
        || { echo "Utilities missing / not executable"; exit 1; }

getc(){ "$GETFCLASS" "$1"; }
downgrade(){ echo "$1" | "$SETFCLASS" -c "$2" "$3" 2>&1; }
rset(){ local ans=$1 dir=$2 cls=$3
        if [[ -n $ans ]]; then echo "$ans" | "$SETFCLASS" -c "$cls" -r "$dir" >/dev/null
        else                    "$SETFCLASS" -c "$cls" -r "$dir" >/dev/null
        fi; }

tmp=$(mktemp -d /tmp/compsec_tests.XXXX); trap 'rm -rf "$tmp"' EXIT
cd "$tmp"

##############################################################################
# T-00 A  illegal class values on real file: exit≠0 AND value unchanged
##############################################################################
touch badf                              # default class 0
for bad in foo -1 4; do
    orig=$(getc badf)
    if "$SETFCLASS" -c "$bad" badf 2>/dev/null; then
        fail "T-00A setfclass returned 0 for bad value $bad"
    fi
    new=$(getc badf)
    assert_eq "$orig" "$new" "T-00A bad value $bad altered classification"
done
pass "T-00A  bad values: non-zero exit & classification unchanged"

##############################################################################
# T-00 B  syntactically valid but path missing
##############################################################################
"$SETFCLASS" -c 2 /no/such/file 2>/dev/null && \
    fail "T-00B non-existent path accepted"
pass "T-00B  non-existent path rejected"

##############################################################################
# T-01  default classification = 0
##############################################################################
touch f
assert_eq 0 "$(getc f)" "T-01 default not 0"
pass "T-01  default value 0"

##############################################################################
# T-02  ascend 0→1→2→3 (silent)
##############################################################################
for cls in 1 2 3; do
    "$SETFCLASS" -c "$cls" f < /dev/null
    assert_eq "$cls" "$(getc f)" "T-02 ascend to $cls failed"
done
pass "T-02  ascend silent & correct"

##############################################################################
# T-03  single-file downgrade with prompt & lowercase y
##############################################################################
for tgt in 2 1 0; do
    out=$(downgrade y "$tgt" f)
    [[ -n $out ]] || fail "T-03 no prompt for $tgt"
    assert_eq "$tgt" "$(getc f)" "T-03 descend to $tgt failed"
done
pass "T-03  prompt shown; lowercase y accepted"

##############################################################################
# T-04  uppercase Y prompts but refuses
##############################################################################
"$SETFCLASS" -c 3 f
out=$(downgrade Y 2 f)
[[ -n $out ]] || fail "T-04 no prompt on uppercase Y"
assert_eq 3 "$(getc f)" "T-04 uppercase Y wrongly accepted"
pass "T-04  uppercase Y refused"

##############################################################################
# T-05  any other char refused
##############################################################################
out=$(downgrade n 2 f)
[[ -n $out ]] || fail "T-05 no prompt on 'n'"
assert_eq 3 "$(getc f)" "T-05 non-y answer wrongly accepted"
pass "T-05  non-y answers refused"

##############################################################################
# Build 3-level directory tree
##############################################################################
mkdir -p d1/d2/d3
touch d1/f1 d1/d2/f2 d1/d2/d3/f3

##############################################################################
# T-06  recursive ascend 0→1→2→3 (silent)
##############################################################################
for cls in 1 2 3; do
    rset "" d1 "$cls"
    for f in d1/f1 d1/d2/f2 d1/d2/d3/f3; do
        assert_eq "$cls" "$(getc "$f")" "T-06 ascend $cls failed on $f"
    done
done
pass "T-06  recursive ascend silent & correct"

##############################################################################
# T-07  recursive downgrade with lowercase y & prompt
##############################################################################
for cls in 2 1 0; do
    out=$(echo y | "$SETFCLASS" -c "$cls" -r d1 2>&1)
    [[ -n $out ]] || fail "T-07 no prompt on recursive $cls"
    for f in d1/f1 d1/d2/f2 d1/d2/d3/f3; do
        assert_eq "$cls" "$(getc "$f")" "T-07 descend $cls failed on $f"
    done
done
pass "T-07  recursive prompt + lowercase y accepted"

##############################################################################
# T-08  recursive uppercase Y refused
##############################################################################
rset "" d1 3
out=$(echo Y | "$SETFCLASS" -c 2 -r d1 2>&1)
[[ -n $out ]] || fail "T-08 no prompt on uppercase Y (recursive)"
for f in d1/f1 d1/d2/f2 d1/d2/d3/f3; do
    assert_eq 3 "$(getc "$f")" "T-08 uppercase Y changed $f"
done
pass "T-08  recursive uppercase Y refused"

##############################################################################
# T-09  value stored in security.compsec
##############################################################################
attr=$(getfattr -n security.compsec --only-values f 2>/dev/null | \
       od -An -t u4 | awk '{print $1}')
assert_eq 3 "$attr" "T-09 xattr mismatch"
pass "T-09  attribute stored under security.compsec"

printf '\n%sAll tests passed – lowercase-y rule enforced.%s\n' "$grn" "$rst"
