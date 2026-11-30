#!/bin/bash
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq libfaketime stress-ng git binutils > /out/apt.log 2>&1
tail -2 /out/apt.log
ls /usr/lib/x86_64-linux-gnu/faketime
ls /usr/bin | grep -E "^(git|stress-ng)$"
