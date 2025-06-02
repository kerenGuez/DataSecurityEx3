set -uo pipefail
export SHARED=/shared
IFS=$'\n\t'; SHARED=/shared; GR=$'\e[32m'; RD=$'\e[31m'; RS=$'\e[0m'

############################################################################
# get_class()  – exact version you provided
############################################################################
get_class() {
    for num in 3 2 1; do
        ( /bin/cat"$num" "$SHARED/$num.txt" >/dev/null 2>&1 )
        if [ $? -eq 0 ]; then  echo "$num"; return 0; fi
    done
    echo 0; return 1
}

ok () { printf '%sPASS%s %s\n' "$GR" "$RS" "$*"; }
bad() { printf '%sFAIL%s %s\n' "$RD" "$RS" "$*"; exit 1; }
eq () { [ "$1" = "$2" ] || bad "$3 (exp $1 got $2)"; }

############################################################################
# detect parent class
############################################################################
P=$(get_class); echo "== Parent class $P =="

############################################################################
# A — inheritance: fork & check
############################################################################
child=$( ( get_class ) )
eq "$P" "$child" "A-inheritance";  ok "A-inheritance parent=$P → child=$child"

############################################################################
# B — allowed downward shells  (only lower than P)
############################################################################
for T in $(seq $((P-1)) -1 0); do
    out=$(
        /bin/bash$T -c '
            echo "$0";                 # print shell name
            '"$(typeset -f get_class)"'
            get_class
        '
    )
    shell_name=$(echo "$out" | head -n1)
    class_val=$(echo  "$out" | tail -n1)
    exp_shell="/bin/bash$T"
    eq "$exp_shell" "$shell_name" "B-exec shell name p=$P→$T"
    eq "$T" "$class_val"            "B-exec class     p=$P→$T"
    ok "B-exec p=$P → bash$T  class=$class_val"
done

############################################################################
# C — forbidden upward shells  (higher than P)
############################################################################
for T in $(seq $((P+1)) 3); do
    /bin/bash$T -c ':' >/dev/null 2>&1 && RC=0 || RC=$?
    if [ $RC -ne 0 ]; then
        ok "C-denial p=$P → bash$T correctly blocked (rc=$RC)"
    else
        bad "C-denial p=$P → bash$T permitted"
    fi
done

