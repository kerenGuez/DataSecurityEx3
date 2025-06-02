#!/bin/bash

echo "copying access.sh..."
cp /home/compsec/ex3/access_test.sh /home/compsec/ex3/access0_test.sh
cp /home/compsec/ex3/access_test.sh /home/compsec/ex3/access1_test.sh
cp /home/compsec/ex3/access_test.sh /home/compsec/ex3/access2_test.sh
cp /home/compsec/ex3/access_test.sh /home/compsec/ex3/access3_test.sh

cp /home/compsec/ex3/process_class_inner.sh /home/compsec/ex3/process_class_inner_0.sh
cp /home/compsec/ex3/process_class_inner.sh /home/compsec/ex3/process_class_inner_1.sh
cp /home/compsec/ex3/process_class_inner.sh /home/compsec/ex3/process_class_inner_2.sh
cp /home/compsec/ex3/process_class_inner.sh /home/compsec/ex3/process_class_inner_3.sh

echo "setting tests access level to 3"
./setfclass -c 3 /home/compsec/ex3/run_all_tests.sh
./setfclass -c 3 /home/compsec/ex3/process_class_master.sh
./setfclass -c 3 /home/compsec/ex3/process_class_inner_3.sh
./setfclass -c 2 /home/compsec/ex3/process_class_inner_2.sh
./setfclass -c 1 /home/compsec/ex3/process_class_inner_1.sh
./setfclass -c 0 /home/compsec/ex3/process_class_inner_0.sh


echo "setting classes for access.sh..."
./setfclass -c 0 /home/compsec/ex3/access0_test.sh
./setfclass -c 1 /home/compsec/ex3/access1_test.sh
./setfclass -c 2 /home/compsec/ex3/access2_test.sh
./setfclass -c 3 /home/compsec/ex3/access3_test.sh

echo "setting classes for shared files..."
./setfclass -c 0 /shared/0.txt
./setfclass -c 1 /shared/1.txt
./setfclass -c 2 /shared/2.txt
./setfclass -c 3 /shared/3.txt

echo "making all scripts executable..."
chmod +x /home/compsec/ex3/access*_test.sh
chmod +x /home/compsec/ex3/update_read_access.sh
chmod +x /home/compsec/ex3/reset_shared_files.sh
chmod +x /home/compsec/ex3/check_content_shared_files.sh
chmod +x /home/compsec/ex3/run_all_tests.sh
chmod +x /home/compsec/ex3/process_class_*
