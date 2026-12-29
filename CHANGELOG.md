# Changelog

All notable changes to **AcousticProbe** are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Pure Python 3.12 stdlib + NumPy (`numpy>=1.26`) offline acoustic measurement engine (`acoustic_probe.py`).
- Farina exponential sine sweep (ESS) generator + analytic inverse filter, Kirkeby regularized FFT deconvolution, and band-limited GCC-PHAT with 8× sinc sub-sample delay estimation (`0.00000ms` synthetic error).
- 1/6-octave room frequency response, 20–300 Hz room-mode detection, and PEQ cut recommendations.
- Microphone silence floor RMS, 50/60 Hz hum, and clipping diagnostics (`analyze-mic`).
- Hardened WAV input validation (sample-rate/channel/frame/file-size ceilings preventing FFT memory amplification) and overwrite/reparse-point defenses.
- Self-contained deep blue-gray inline SVG HTML report (`#0f172a` / `#162033`, zero external CDN, XSS-safe, redacted paths).
- `__version__ = "1.0.0"`, `--version`, UTF-8 stdout/stderr reconfiguration, and `os.path.realpath` short-path compatibility.
- Cross-platform GitHub Actions CI (`ubuntu-latest` + `windows-latest`).
