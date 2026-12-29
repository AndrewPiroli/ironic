# ironic
Research emulator for the ARM9 core in the Nintendo Wii.

Credit is due to the following projects and resources that have guided the 
implementation since the beginning:

- [Team Twiizers' fork of Skyeye](https://github.com/marcan/skyeye-starlet)
- [MINI](https://github.com/fail0verflow/mini)
- [Wiibrew](https://wiibrew.org)
- [YAGCD](https://gc-forever.com/yagcd/)
- [libogc](https://github.com/devkitPro/libogc)
- [archshift/llama](https://github.com/archshift/llama)
- [MerryMage/dynarmic](https://github.com/MerryMage/dynarmic)
- All of the folks who still work on Wii/GC homebrew

## Quick Roadmap
- [x] Execution through the boot ROM
- [x] Execution through IOS first-stage bootloader
- [x] Execution through IOS second-stage bootloader
- [x] Execution in the IOS kernel
- [x] Broadway/PowerPC-world HLE
- [x] Broadway LLE (Preview, No application support yet) Provided by [libppcemu](https://github.com/techflashYT/libppcemu/).
- [x] Emulated SDHC (SD card) support. (Alpha quality ATM! Place sd image as "sd.img" to connect card)
- [ ] Emulated USB support?
- [ ] Emulated WLAN functionality?
- [ ] Write a bunch of tests
- [ ] Guest debugging functionality (perhaps via GDB, or some UI?)
- [ ] Go fast (performance optimizations, i.e. a JIT backend, etc)
- [ ] Tools for fuzzing guest code
- [ ] Other related tools?

ironic is primarily developed on Linux and macOS (x86-64 and AArch64).
Support for Windows is provided on best-effort basis. For technical reasons, minimum support is at Windows 10 1809 and Server 2019.


## Compatibility matrix
Rough matrix of what software versions get to what stages in the boot process
| Software Versions              | past boot1? | past boot2? | into IOS? | Notes        |
|--------------------------------|-------------|-------------|-----------|--------------|
| boot1b, boot2v4 (No BootMii)   | Yes         | Yes         | Yes       | None         |
| boot1b, boot2v4 with BootMii   | Yes         | Yes         | Yes       | None         |
| boot1c, boot2v4                | Yes         | Yes         | Yes       | None         |
| boot1d, boot2v4                | Yes         | Yes         | Yes       | None         |
| TODO: More results             |             |             |           |              |

## Contributing
Contributions are welcome from all free persons. The original repo did not specify a license other than
"as permissive as possible".


## Building
I use Nightly by default, so you may have to do something like this:
```
$ git clone https://github.com/AndrewPiroli/ironic && cd ironic/
...
$ rustup toolchain install nightly
$ rustup override set nightly
$ cargo build --release
```

## Usage
In order to boot, `ironic` expects the following files to live in the project 
directory:

- `boot0.bin` - **Optional** The Wii boot ROM dumped from your console
- `nand.bin` - The NAND flash data dumped from your console
- `otp.bin` - The associated OTP/fused memory dumped from your console
- `seeprom.bin` - The associated SEEPROM memory dumped from your console

The included script `create_binfiles_from_nand.sh`/`create_binfiles_from_nand.bat` will generate otp.bin and seeprom.bin for you using your nand.bin

You can run the emulator with the interpreter backend like this:
```
$ cargo run --release
```

The `ironic-tui` target includes a TCP server for PPC HLE. Enable it with
`-r` to listen on `127.0.0.1:55022`, or use `--remote <PORT>` to select a
port. The server starts with the emulator; IOS IPC becomes available after
Broadway and the initial ARM acknowledgement are ready.

Tools for interacting with the server and representing processes on the
PowerPC-side of the machine can be found in [`pyronic/`](pyronic/). Install
its dependencies and run scripts with its virtual environment:

```
$ pyronic/venv/bin/python -m pip install -r pyronic/requirements.txt
$ pyronic/venv/bin/python pyronic/es_gettitles.py
```

### Optional boot0
The emulator comes with an embedded boot0 that is good enough for booting the system. It is not and will never be faithful to the real boot0 shipped on Wii consoles. If you would like to use a real boot0, dump it from your Wii using [Xyzzy-mod](https://github.com/DarkMatterCore/xyzzy-mod/releases/latest) and place the file boot0.bin in your working directory (or pass the --boot0 command line argument).
This embedded boot0 is open source and free to share under the BSD license. See the friiboot0 folder for more details.
