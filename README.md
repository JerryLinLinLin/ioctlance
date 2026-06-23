## Current Fork Notes (since `ece7aa0def1d9b8136cddeb8a32a5b4b59698539`)
This fork adds Windows-native setup, broader generic BYOVD primitive coverage, and an opt-in per-IOCTL subprocess coordinator while preserving the existing Docker/Linux workflow.

- Added `uv` project metadata (`pyproject.toml`, `uv.lock`, `.python-version`) so IOCTLance can be initialized and run locally on Windows with `uv sync` and `uv run python analysis/ioctlance.py ...`.
- Removed the local Windows dependency on external `objdump`/binutils for opcode scanning by using Python/Capstone-based instruction inspection.
- Improved IOCTL handler recovery with static DriverObject dispatch-store discovery before falling back to dynamic DriverEntry exploration.
- Added generic IOCTL context and taint/provenance helpers for CTL_CODE decoding, transfer-method buffer mapping, buffer-size checks, and object/handle provenance.
- Expanded sink coverage for BYOVD-relevant primitives including port I/O `in/out`, `rdmsr/wrmsr`, physical memory mapping, registry value/key mutation, file delete/tamper, process/job termination, and access/reachability metadata.
- Reclassified noisy buffered `SystemBuffer` cases into size-aware findings where appropriate, while keeping true raw-pointer and missing-probe cases.
- Added opt-in `--parallel-ioctls N` mode that discovers IOCTLs once, runs focused worker subprocesses for expensive fanout cases, merges JSON output, and adaptively stays monolithic on smaller drivers.
- Added unit/regression coverage for CTL_CODE helpers, method buffer mapping, taint roots, range checks, provenance lookup, and parallel worker/merge helpers.
- Regression-tested with `pcdhost.sys`, `wamsdk.sys`, `zamguard64.sys`, `AsIO64.sys`, and additional drivers under `C:\projects\sys_set`; new detection logic is generic and does not hardcode driver names, IOCTL values, or absolute addresses.

# IOCTLance
<p align="center">
  <img src="asset/ioctlance.jfif" width="30%">
</p>

## Description
Presented at [CODE BLUE 2023](https://codeblue.jp/2023/en/), this project titled [Enhanced Vulnerability Hunting in WDM Drivers with Symbolic Execution and Taint Analysis](https://drive.google.com/file/d/1lEegyJ1SBB_lDts6F3W3JPySucM3nugR/view?usp=sharing) introduces IOCTLance, a tool that enhances its capacity to detect various vulnerability types in Windows Driver Model (WDM) drivers. In a comprehensive evaluation involving 104 known vulnerable WDM drivers and 328 unknown ones, IOCTLance successfully unveiled 117 previously unidentified vulnerabilities within 26 distinct drivers. As a result, 41 CVEs were reported, encompassing 25 cases of denial of service, 5 instances of insufficient access control, and 11 examples of elevation of privilege.

## Features
### Target Vulnerability Types
- map physical memory
- controllable process handle
- buffer overflow
- null pointer dereference
- read/write controllable address
- arbitrary shellcode execution
- arbitrary wrmsr
- arbitrary out
- dangerous file operation
- arbitrary process termination
- close controllable handle in different process context

### Optional Customizations
- length limit
- loop bound
- total timeout
- IoControlCode timeout
- recursion
- symbolize data section


## Build
### uv (Windows/local)
```
uv sync
uv run python analysis/ioctlance.py -h
uv run python evaluation/statistics.py -h
```

To analyze drivers locally:
```
uv run python analysis/ioctlance.py dataset
```

The uv environment uses a managed CPython 3.10 interpreter and installs the pinned `angr` stack from `pyproject.toml`/`uv.lock`. Opcode scanning is handled in Python with Capstone, so no external `objdump`/binutils install is required for the local Windows workflow. Docker/Linux remains the most reproducible environment for complete analysis.

### Docker (Recommended)
```
docker build .
docker run -it <IOCTLance IMAGE ID> bash
```

### Local
```
dpkg --add-architecture i386
apt-get update
apt-get install git build-essential python3 python3-pip python3-dev htop vim sudo \
                openjdk-8-jdk zlib1g:i386 libtinfo5:i386 libstdc++6:i386 libgcc1:i386 \
                libc6:i386 libssl-dev nasm binutils-multiarch qtdeclarative5-dev libpixman-1-dev \
                libglib2.0-dev debian-archive-keyring debootstrap libtool libreadline-dev cmake \
                libffi-dev libxslt1-dev libxml2-dev

pip install angr==9.2.18 ipython==8.5.0 ipdb==0.13.9
```

## Analysis
```
# python3 analysis/ioctlance.py -h
usage: ioctlance.py [-h] [-i IOCTLCODE] [-T TOTAL_TIMEOUT] [-t TIMEOUT] [-l LENGTH] [-b BOUND]
                    [-g GLOBAL_VAR] [-a ADDRESS] [-e EXCLUDE] [-o] [-r] [-c] [-d]
                    [--parallel-ioctls PARALLEL_IOCTLS] path

positional arguments:
  path                  dir (including subdirectory) or file path to the driver(s) to analyze

optional arguments:
  -h, --help            show this help message and exit
  -i IOCTLCODE, --ioctlcode IOCTLCODE
                        analyze specified IoControlCode (e.g. 22201c)
  -T TOTAL_TIMEOUT, --total_timeout TOTAL_TIMEOUT
                        total timeout for the whole symbolic execution (default 1200, 0 to unlimited)
  -t TIMEOUT, --timeout TIMEOUT
                        timeout for analyze each IoControlCode (default 40, 0 to unlimited)
  -l LENGTH, --length LENGTH
                        the limit of number of instructions for technique LengthLimiter (default 0, 0
                        to unlimited)
  -b BOUND, --bound BOUND
                        the bound for technique LoopSeer (default 0, 0 to unlimited)
  -g GLOBAL_VAR, --global_var GLOBAL_VAR
                        symbolize how many bytes in .data section (default 0 hex)
  -a ADDRESS, --address ADDRESS
                        address of ioctl handler to directly start hunting with blank state (e.g.
                        140005c20)
  -e EXCLUDE, --exclude EXCLUDE
                        exclude function address split with , (e.g. 140005c20,140006c20)
  -o, --overwrite       overwrite x.sys.json if x.sys has been analyzed (default False)
  -r, --recursion       do not kill state if detecting recursion (default False)
  -c, --complete        get complete base state (default False)
  -d, --debug           print debug info while analyzing (default False)
  --parallel-ioctls PARALLEL_IOCTLS
                        run discovered IoControlCodes in parallel subprocesses (default 0 disabled)
```


## Evaluation
```
# python3 evaluation/statistics.py -h
usage: statistics.py [-h] [-w] path

positional arguments:
  path        target dir or file path

optional arguments:
  -h, --help  show this help message and exit
  -w, --wdm   copy the wdm drivers into <path>/wdm
```


## Test
1. Compile the testing examples in [test](./test) to generate testing driver files.
2. Run IOCTLance against the drvier files.


## Reference
- [ucsb-seclab/popkorn-artifact](https://github.com/ucsb-seclab/popkorn-artifact)
- [eclypsium/Screwed-Drivers](https://github.com/eclypsium/Screwed-Drivers)
- [koutto/ioctlbf](https://github.com/koutto/ioctlbf)
- [Living Off The Land Drivers](https://www.loldrivers.io/)
