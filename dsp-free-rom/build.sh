#!/bin/sh
# Rebuild the free DSP ROMs.  The results are committed, and get embedded into ironic.
set -e
cd "$(dirname "$0")"
python3 assemble.py dsp_rom.ds dsp_rom.bin
python3 generate_coefs.py dsp_coef.bin
