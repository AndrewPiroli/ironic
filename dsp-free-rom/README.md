# Free DSP ROM replacements

The GameCube/Wii DSP has a mask ROM of code (IROM) and one of resampling coefficients (DROM).
These are Dolphin's freely licensed replacements for them, which get embedded into ironic and used
when you don't supply dumps of your own console's ROMs.

`dsp_rom.ds`, `dsp_rom_readme.txt` and `generate_coefs.py` come from
[Dolphin](https://github.com/dolphin-emu/dolphin/tree/master/docs/DSP/free_dsp_rom)
(GPL-2.0-or-later). `generate_coefs.py` has been modified to not need numpy, and `assemble.py` is a
minimal assembler for `dsp_rom.ds`, so that only Python 3.10+ is needed to rebuild:

```
$ ./build.sh
```

The replacements are good enough for the usual audio ucodes, but are missing some functions of the
real IROM, notably the memory card unlock cipher. To use real dumps (8 KiB IROM and 4 KiB DROM),
name them `dsp_rom.bin` and `dsp_coef.bin` in the working directory, or pass `--dsp-irom` and
`--dsp-drom`.
