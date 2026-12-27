#!/usr/bin/env python3

from struct import unpack
from pyronic.client import *
from sys import argv
from os.path import basename

if len(argv) < 2:
    print("Please provide a directory to create!")
    exit(1)

ipc = IPCClient()
fs = ipc.IOSOpen("/dev/fs")
print(f"fs fd: {fs}")

print("Creating dir...")
filestruct = ipc.alloc_raw(0x4a)
filestruct.write(pack("<LH64sBBBB", 0, 0, argv[1].encode("utf8"), 3, 3, 2, 0))
res = ipc.IOSIoctl(fs, FS.CreateDir, filestruct, ipc.alloc_raw(0))
print(f"fs createdir res: {res}")
if res != 0:
    print("createdir failed")
    ipc.IOSClose(fs)
    ipc.shutdown()
    exit(1)

print("success")
ipc.IOSClose(fs)
ipc.shutdown()

