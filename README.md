# 多音箱延时标定与房间驻波诊断仪（AcousticProbe）

> 纯 NumPy、零硬件 API 的离线 WAV 扫频反卷积、亚采样测距与驻波分析工具。

[![CI](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **亚采样延时与极性测距（`measure-delay`）**：结合 Farina 对数扫频（ESS）、Kirkeby FFT 反卷积与带限 GCC-PHAT 8× Sinc 插值，纯数字仿真误差达 `0.00000 ms`。
- **房间频响与低频驻波诊断（`analyze-room`）**：执行 1/6 倍频程频响分析，定位 `20–300 Hz` 驻波峰谷并输出 PEQ 均衡建议。
- **麦克风底噪体检（`analyze-mic`）**：量化静音录音 RMS 底噪、50/60 Hz 工频嗡声干扰与削波风险。
- **纯离线信号处理**：绝不导入或调用 `winsound`、`sounddevice`、`pyaudio` 等外放/录音硬件 API，支持 `gen-sweep` 与 `bench-sim` 离线基准仿真。

## 快速开始

仅依赖 `numpy>=1.26` 与 Python 3.12+ 标准库：

```bash
pip install -r requirements.txt

# 1. 运行纯数字声学仿真基准并生成离线 HTML 报告
python -B acoustic_probe.py bench-sim --out-html ./state/demo.html --out-json ./state/demo.json

# 2. 生成 Farina ESS 扫频与逆滤波 WAV（仅写文件，不外放）
python -B acoustic_probe.py gen-sweep --out ./state/sweep.wav --out-inverse ./state/inv.wav --fs 48000 --duration 2.0

# 3. 测算主/副音箱声学延时差与极性
python -B acoustic_probe.py measure-delay --ref ./state/sweep.wav --primary ./state/spk1.wav --secondary ./state/spk2.wav

# 4. 房间驻波分析与麦克风底噪体检
python -B acoustic_probe.py analyze-room --ref ./state/sweep.wav --rec ./state/spk1.wav --out-html ./state/room.html
python -B acoustic_probe.py analyze-mic --wav ./state/silence.wav
```

## 设计原则与安全边界

- **畸形 WAV 内存防护**：严格限制采样率、声道数、帧数与文件体积上限，防止 FFT 内存放大炸弹。
- **源文件保护**：拒绝覆盖输入源文件，跳过并拦截符号链接及 NTFS 重解析点。
- **离线自包含报告**：HTML 报告采用深蓝灰主题（`#0f172a` / `#162033`），脱敏本地路径并转义全部动态文本；单测命令为 `python -B -m unittest discover -s tests -v`。

---

<details>
<summary>English Documentation</summary>

# AcousticProbe

**Offline Multi-Speaker Delay Calibration & Room-Mode Analyzer**

Repository: <https://github.com/3090568928-hub/AcousticProbe>

## Workflow

```mermaid
flowchart LR
    A["Reference Sweep WAV\n(Farina ESS)"] --> B["Kirkeby FFT Deconvolution\nImpulse Response"]
    C["Speaker Recording WAV\n(Offline Input)"] --> B
    B --> D["Band-Limited GCC-PHAT\n8x Sinc Sub-Sample Delay"]
    B --> E["1/6-Octave Response\nRoom Modes & PEQ Advice"]
    F["Silence Recording WAV"] --> G["Noise Floor / Hum / Clipping"]
    D --> H["Offline Slate-Blue SVG HTML"]
    E --> H
    G --> H
```

## Key Features

- **Dependencies**: Python 3.12+ and `numpy>=1.26` only. Zero audio hardware imports, zero network access, `sys.dont_write_bytecode = True`.
- **Algorithms**: Farina exponential sine sweep (ESS), Kirkeby regularized FFT deconvolution, band-limited GCC-PHAT with 8× sinc sub-sample interpolation, 1/6-octave room-mode detection & PEQ suggestions, and mic noise/hum/clipping diagnostics.
- **Hardening**: Strict WAV frame/channel/sample-rate/size limits to prevent FFT memory amplification, overwrite guards, symlink/NTFS reparse-point checks, path redaction, and XSS-safe deep blue-gray inline SVG HTML reports.

## Quick Start

```bash
pip install -r requirements.txt
python -B acoustic_probe.py --version
python -B acoustic_probe.py bench-sim --out-html ./state/demo.html --out-json ./state/demo.json
python -B acoustic_probe.py gen-sweep --out ./state/sweep.wav --out-inverse ./state/inv.wav --fs 48000 --duration 2.0
python -B acoustic_probe.py measure-delay --ref ./state/sweep.wav --primary ./state/spk1.wav --secondary ./state/spk2.wav
python -B acoustic_probe.py analyze-room --ref ./state/sweep.wav --rec ./state/spk1.wav --out-html ./state/room.html
python -B acoustic_probe.py analyze-mic --wav ./state/silence.wav
```

## Testing

```bash
python -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)

</details>
