#!/bin/bash3
# /home/compsec/ex3/process_class_master.sh
set -uo pipefail; IFS=$'\n\t'

BASE=/home/compsec/ex3/process_class_inner_
for p in 3 2 1 0; do /bin/su3 -l "user$p" -c "/bin/bash$p ${BASE}${p}.sh"; done
echo "All manual-exec tests finished."

