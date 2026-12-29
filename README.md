# 多音箱零误差延时标定与房间驻波诊断仪（AcousticProbe）

**纯 Python 3.12 标准库 + NumPy · 零硬件外放/录音 API · 离线 WAV 信号处理 · 亚采样测距**

[![CI](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

仓库地址：<https://github.com/3090568928-hub/AcousticProbe>

---

## 核心能力

- **零硬件副作用**：绝不导入或调用 `winsound` / `sounddevice` / `pyaudio` 等任何外放或录音硬件库，100% 离线处理 WAV 文件。
- **亚采样延时测距（Farina ESS + Kirkeby 反卷积 + 带限 GCC-PHAT 8× Sinc）**：纯数字仿真基准误差可达 `0.00000 ms`，精准测出多音箱声学延时差与反相极性。
- **1/6 倍频程房间频响与驻波体检**：自动识别 20–300 Hz 低频驻波峰谷并给出 PEQ 削峰参数建议。
- **麦克风底噪体检**：检测静音底噪 RMS、50/60 Hz 工频嗡声干扰与削波风险。
- **红队加固防线**：限制畸形 WAV 采样率/声道/帧数/体积（防 FFT 内存炸弹）、拒绝覆盖源文件、跳过软链接/NTFS 重解析点，并自动脱敏路径与转义 HTML。
- **极简依赖**：仅依赖 `numpy>=1.26`，`sys.dont_write_bytecode = True` 不留 `.pyc`。

## 声学测量流程图

```mermaid
flowchart LR
    A["参考扫频 WAV<br/>(Farina ESS)"] --> B["Kirkeby FFT 反卷积<br/>脉冲响应 IR"]
    C["音箱录音 WAV<br/>(离线输入)"] --> B
    B --> D["带限 GCC-PHAT<br/>8x Sinc 亚采样延时"]
    B --> E["1/6 倍频程频响<br/>低频驻波与 PEQ 建议"]
    F["静音录音 WAV"] --> G["底噪 / 50Hz 嗡声 / 削波体检"]
    D --> H["深蓝灰离线 SVG HTML 报告"]
    E --> H
    G --> H
```

## 快速上手

```bash
pip install -r requirements.txt

# 查看版本
python -B acoustic_probe.py --version

# 1. 运行纯数字物理声学仿真基准
python -B acoustic_probe.py bench-sim --out-html ./state/demo.html --out-json ./state/demo.json

# 2. 生成 Farina 对数扫频 WAV（不自动播放）
python -B acoustic_probe.py gen-sweep --out ./state/sweep.wav --out-inverse ./state/inv.wav --fs 48000 --duration 2.0

# 3. 测算主/副音箱延时差与极性
python -B acoustic_probe.py measure-delay --ref ./state/sweep.wav --primary ./state/spk1.wav --secondary ./state/spk2.wav

# 4. 房间频响与低频驻波 PEQ 建议
python -B acoustic_probe.py analyze-room --ref ./state/sweep.wav --rec ./state/spk1.wav --out-html ./state/room.html

# 5. 麦克风静音底噪与工频干扰体检
python -B acoustic_probe.py analyze-mic --wav ./state/silence.wav
```

## 离线测试

```bash
python -B -m unittest discover -s tests -v
```

<details>
<summary>English Documentation</summary>

### AcousticProbe — Offline Multi-Speaker Delay Calibration & Room-Mode Analyzer

- **Dependencies**: Python 3.12+ and `numpy>=1.26` only. Zero audio hardware imports, zero network access, `sys.dont_write_bytecode = True`.
- **Algorithms**: Farina exponential sine sweep (ESS), Kirkeby regularized FFT deconvolution, band-limited GCC-PHAT with 8× sinc sub-sample interpolation, 1/6-octave room-mode detection & PEQ suggestions, and mic noise/hum/clipping diagnostics.
- **Hardening**: Strict WAV frame/channel/sample-rate/size limits to prevent FFT memory amplification, overwrite guards, symlink/NTFS reparse-point checks, path redaction, and XSS-safe deep blue-gray inline SVG HTML reports.
- **Quick start**: `pip install -r requirements.txt && python -B acoustic_probe.py bench-sim --out-html ./state/demo.html`.
- **License**: MIT.

</details>

## License

[MIT](LICENSE)
