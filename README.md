# 多音箱延时标定与房间驻波诊断仪（AcousticProbe）

> 纯 NumPy、零硬件 API 的离线 WAV 扫频反卷积、亚采样声学测距、低频驻波诊断与麦克风底噪分析引擎。

[![CI](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/AcousticProbe/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-2563eb)](CHANGELOG.md)
[![Runtime](https://img.shields.io/badge/python-3.12%2B%20%7C%20NumPy%20Only-0f766e)](requirements.txt)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

桌面多音箱混合播放时，不同传输链路常带来数毫秒到数十毫秒的到达延迟差；小房间低频段则容易出现显著驻波峰谷，导致人声浑浊或低频轰鸣。AcousticProbe 完全基于离线 WAV 文件与 `numpy>=1.26` 数值计算运行，绝不导入或调用任何外放/录音硬件接口（如 `winsound`、`sounddevice`、`pyaudio`），为延时标定、频响诊断与麦克风静音底噪体检提供可复现、可审计的量化工具链。

## 目录导航

- [处理流水线](#处理流水线)
- [核心功能与算法详解](#核心功能与算法详解)
- [安装与完整 CLI 速查](#安装与完整-cli-速查)
- [设计原则与安全边界](#设计原则与安全边界)
- [项目目录结构](#项目目录结构)
- [离线测试与验证](#离线测试与验证)
- [常见问题与排障](#常见问题与排障)
- [开源协议与英文摘要](#开源协议与英文摘要)

---

## 处理流水线

```mermaid
flowchart LR
    Ref["参考扫频 WAV (Farina ESS)"] --> Dec["Kirkeby 正则化 FFT 反卷积 IR"]
    Rec["音箱录音 WAV (离线输入)"] --> Dec
    Dec --> Delay["GCC-PHAT 8x Sinc 亚采样延时与极性测距"]
    Dec --> Room["1/6 倍频程频响 / 20-300Hz 驻波与 PEQ"]
    Mic["麦克风静音录音 WAV"] --> Noise["底噪 RMS / 50-60Hz 工频 / 削波检测"]
    Delay --> Out["深蓝灰内联 SVG HTML 报告与 JSON"]
    Room --> Out
    Noise --> Out
```

---

## 核心功能与算法详解

| 模块 / 子命令 | 核心算法与函数 | 关键能力与基准特征 |
| :--- | :--- | :--- |
| **`gen-sweep`** | `generate_ess` / `build_channel_sweep` | 生成 Farina 对数扫频（ESS）与解析逆滤波器 WAV；支持 `7` 种通道模式（`mono`/`left`/`right`/`center`/`tri-seq`/`tri-3ch`/`bundle`）、`16`/`24-bit` PCM 与汉宁淡入淡出防爆音，仅写文件绝不播放。 |
| **`measure-delay`** | `deconvolve_ir` / `gcc_phat_delay` / `measure_speaker_delay` | 结合 Kirkeby 正则化 FFT 反卷积与带限 GCC-PHAT `8×` Sinc 亚采样插值，支持主/副/第三音箱到达延时差与极性检测；纯数字仿真误差 `0.00000 ms`。 |
| **`analyze-room`** | `fractional_octave_smooth` / `estimate_rt60_schroeder` / `biquad_peaking_coeffs` | 执行 `1/6` 倍频程频响平滑、Schroeder 积分 RT60 估算、`20–300 Hz` 驻波峰谷识别（默认阈值 `±6.0 dB`）并给出二阶 PEQ 削峰建议。 |
| **`analyze-mic`** | `analyze_mic_noise` | 量化静音录音 RMS 底噪、`50/60 Hz` 工频嗡声突出度与削波样本（默认判定门限 `0.999`）。 |
| **`report`** | `render_html_report` | 将测量结果或综合 JSON 渲染为深蓝灰（`#0f172a` / `#162033`）单页自包含内联 SVG 交互报告，零外网 CDN。 |
| **`bench-sim`** | `simulate_room_channel` / `run_bench_sim` | 纯数字声学仿真基准，默认模拟主到达 `3.28 ms`、副箱额外延迟 `+18.50 ms` 与 `125.0 Hz / +9.0 dB / Q=5.5` 驻波峰。 |

### 多通道定位模式说明（`gen-sweep --mode`）

- `mono` / `left` / `right` / `center`：单通道或指定立体声声道扫频文件。
- `tri-seq`：三音箱时分顺序定位测试音（间隔由 `--gap-ms` 控制，默认 `350.0 ms`）。
- `tri-3ch`：离散 3 通道多声道测试文件。
- `bundle`：向 `--out-dir` 一次性导出完整扫频测试包。

### 典型离线标定流程

1. 调用 `gen-sweep --mode bundle` 或 `--out` 生成 Farina ESS 扫频与解析逆滤波器 WAV（推荐 `48 kHz / 24-bit / 2.0 s`）。
2. 在外部播放器中以相同音量逐只回放扫频 WAV，并使用固定位置的测量或桌面麦克风录制各音箱响应 WAV，同时另录 `3–5 s` 静音片段。
3. 运行 `measure-delay` 获取各副音箱相对主音箱的亚采样毫秒差与极性结论（如 `+18.50 ms`），将差值填入混音矩阵或 DSP 延迟槽位。
4. 运行 `analyze-room` 查看 `1/6` 倍频程频响曲线与 `20–300 Hz` 驻波峰谷，按建议频率、品质因数 `Q` 与衰减量配置 PEQ。
5. 运行 `analyze-mic` 确认静音底噪 RMS、`50/60 Hz` 工频干扰及是否存在削波失真。
6. 如需复现或对比算法基准，可随时运行 `bench-sim`（默认生成 `3.28 ms` 主到达、`+18.50 ms` 副箱延迟与 `125 Hz +9.0 dB` 驻波样本）。

### 关键安全常量与阈值一览

| 常量 / 阈值 | 数值 | 作用 |
| :--- | :--- | :--- |
| `MAX_WAV_SAMPLE_RATE` | `384,000 Hz` | 防止畸形头信息触发异常采样率处理 |
| `MAX_WAV_CHANNELS` | `16` | 限制多通道录音内存占用 |
| `MAX_WAV_FRAMES` | `14,400,000` | 限制 `FFT` 反卷积最大长度（`48 kHz` 下约 `5` 分钟） |
| `MAX_WAV_FILE_BYTES` | `128 MB` | 单 WAV 文件读取上限 |
| `MAX_JSON_FILE_BYTES` | `32 MB` | `report --in-json` 输入上限 |
| `clip_threshold` | `0.999` | 归一化样本削波检测默认门限 |

---

## 安装与完整 CLI 速查

### 安装运行时依赖

需要 Python `3.12+`，仅依赖 `numpy>=1.26`：

```bash
git clone https://github.com/3090568928-hub/AcousticProbe.git
cd AcousticProbe
python -m pip install -r requirements.txt
python -B acoustic_probe.py --version
```

可选注册命令入口 `acousticprobe`：

```bash
python -m pip install --no-build-isolation --no-deps -e .
acousticprobe --help
```

### 全部子命令与参数表

| 子命令 | 主要参数 | 默认值 / 选项 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局 | `--version` / `--help` | — | 查看版本号（`1.0.0`）或帮助 |
| `gen-sweep` | `--out` / `--out-inverse` / `--out-dir` | 可选 | 扫频 WAV、解析逆滤波 WAV 或 `--mode bundle` 目录 |
| `gen-sweep` | `--mode` | `mono` | `mono\|left\|right\|center\|tri-seq\|tri-3ch\|bundle` |
| `gen-sweep` | `--fs` / `--duration` / `--f1` / `--f2` | `48000` / `2.0` / `20.0` / `20000.0` | 采样率、时长（秒）及扫频起止频率（Hz） |
| `gen-sweep` | `--bits` / `--amplitude` | `24` / `0.8` | PCM 位深（`16\|24`）与峰值幅度（`0.01~0.999`） |
| `gen-sweep` | `--fade-in-ms` / `--fade-out-ms` / `--pad-ms` / `--gap-ms` | `25.0` / `20.0` / `0.0` / `350.0` | 汉宁淡入淡出、尾段静音及多音箱顺序间隔（ms） |
| `measure-delay` | `--primary` / `--ref` / `--secondary` / `--tertiary` | `--primary` 必填 | 主/参考/副/第三通道录音 WAV |
| `measure-delay` | `--label-primary` / `--label-secondary` / `--label-tertiary` | 默认设备标签 | 自定义各通道显示名称 |
| `measure-delay` | `--f1` / `--f2` / `--out-json` | `20.0` / `20000.0` / 无 | 带限频段与结果 JSON 输出路径 |
| `analyze-room` | `--ref` + `--rec` 或 `--ir` | 二选一 | 扫频参考+录音或直接输入脉冲响应 IR WAV |
| `analyze-room` | `--lf-min` / `--lf-max` / `--threshold-db` | `20.0` / `300.0` / `6.0` | 低频驻波检索频段（Hz）与峰谷判定阈值（dB） |
| `analyze-room` | `--title` / `--out-json` / `--out-html` | 默认标题 / 无 | 报告标题与 JSON/HTML 落盘路径 |
| `analyze-mic` | `--wav` / `--clip-threshold` / `--out-json` | `--wav` 必填 / `0.999` | 静音录音 WAV、削波门限与 JSON 输出 |
| `report` | `--html` / `--in-json` / `--out-json` | `--html` 必填 | 从已有综合 JSON 或多路 WAV 渲染 HTML 报告 |
| `report` | `--ref` / `--primary` / `--secondary` / `--mic-wav` / `--title` | 可选 | 可选合并输入与自定义标签/标题 |
| `bench-sim` | `--out-html` / `--out-json` / `--fs` | `state/acoustic-demo.*` / `48000` | 数字仿真报告输出路径与采样率 |
| `bench-sim` | `--primary-arrival-ms` / `--extra-delay-ms` | `3.28` / `18.50` | 仿真主到达时长与副箱额外延迟（ms） |
| `bench-sim` | `--mode-hz` / `--mode-gain-db` / `--mode-q` | `125.0` / `9.0` / `5.5` | 仿真驻波频率、增益（dB）与品质因数 Q |

### 典型实战命令

```bash
# 1. 运行纯数字声学仿真基准并生成离线 HTML 与 JSON 报告
python -B acoustic_probe.py bench-sim --out-html ./state/demo.html --out-json ./state/demo.json

# 2. 生成 Farina ESS 扫频与解析逆滤波 WAV（仅落盘，不触发播放）
python -B acoustic_probe.py gen-sweep --out ./state/sweep.wav --out-inverse ./state/inv.wav \
  --fs 48000 --duration 2.0 --bits 24

# 3. 测算主/副音箱亚采样延迟差与极性
python -B acoustic_probe.py measure-delay --ref ./state/sweep.wav \
  --primary ./state/spk1.wav --secondary ./state/spk2.wav --out-json ./state/delay.json

# 4. 房间频响/驻波分析与 PEQ 削峰建议
python -B acoustic_probe.py analyze-room --ref ./state/sweep.wav --rec ./state/spk1.wav \
  --threshold-db 6.0 --out-html ./state/room.html --out-json ./state/room.json

# 5. 麦克风静音底噪、工频嗡声与削波体检
python -B acoustic_probe.py analyze-mic --wav ./state/silence.wav --out-json ./state/mic.json
```

---

## 设计原则与安全边界

- **零硬件 API 与零联网**：不导入 `winsound`、`sounddevice`、`pyaudio` 等任何声卡播放/采集库，亦不发起任何网络请求，启用 `sys.dont_write_bytecode = True`。
- **畸形 WAV 与 FFT 内存放大防护**：硬限制采样率上限 `384,000 Hz`（`MAX_WAV_SAMPLE_RATE`）、声道数上限 `16`（`MAX_WAV_CHANNELS`）、最大帧数 `14,400,000`（`48 kHz` 下约 `5` 分钟，`MAX_WAV_FRAMES`）、单 WAV 文件上限 `128 MB`（`MAX_WAV_FILE_BYTES`）及 JSON 输入上限 `32 MB`（`MAX_JSON_FILE_BYTES`）。
- **源文件保护与链接拦截**：拒绝覆盖输入源文件，读写前通过 `is_reparse_or_symlink` / `has_unsafe_reparse_path` 拦截符号链接与 Windows NTFS 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT = 0x0400`）。
- **离线报告安全卫生**：HTML 报告使用 `#0f172a` / `#162033` 深蓝灰主题与纯内联 SVG，内嵌 JSON 经 `safe_json_for_script` 处理，动态文本经 `esc_html` 转义，路径经 `sanitize_path` 脱敏。

---

## 项目目录结构

```text
AcousticProbe/
├── .github/workflows/ci.yml      # ubuntu-latest + windows-latest Python 3.12 CI
├── .gitignore
├── CHANGELOG.md                  # v1.0.0 变更记录
├── LICENSE                       # MIT 许可证
├── README.md                     # 项目首页文档
├── acoustic_probe.py             # ESS、反卷积、GCC-PHAT、驻波/底噪诊断与 SVG 报告 CLI
├── pyproject.toml                # 包元数据与 acousticprobe 命令入口
├── requirements.txt              # 运行时依赖（numpy>=1.26）
└── tests/
    └── test_acoustic_probe.py    # 27 项离线声学算法与安全门禁单测
```

---

## 离线测试与验证

CI 在 `ubuntu-latest` 与 `windows-latest`（Python `3.12`）下执行字节编译、全部 **27** 项离线单测与 CLI 冒烟校验：

```bash
python -B -m compileall -q acoustic_probe.py tests
python -B -m unittest discover -s tests -v
python -B acoustic_probe.py --version
```

测试全部使用内存中合成的确定性声学信号，无需麦克风、音箱或真实录音样本。

---

## 常见问题与排障

| 现象 | 排查与解决方法 |
| :--- | :--- |
| 读取 WAV 时报帧数或文件体积超限 | 超过 `14,400,000` 帧或 `128 MB` 安全上限；请截取有效扫频段落后再执行测量。 |
| 实测时为何没有发出声音 | 本工具严格零硬件 API，`gen-sweep` 只生成 WAV 文件；请使用外部播放器离线播放并自行录音后导入。 |
| 延时测量出现极性反转提示 | 检查两只音箱的接线相位或功放/声卡通道设置是否反相。 |
| 如何将延时结果用于实际对齐 | 将 `measure-delay` 输出的毫秒差值填写至支持延迟微调的混音矩阵（如 VB-Audio Matrix）或 DSP 节点中。 |

---

## 开源协议与英文摘要

本项目采用 [MIT License](LICENSE) 开源发布。

<details>
<summary>English Documentation</summary>

# AcousticProbe v1.0.0

Offline **multi-speaker sub-sample delay calibration, room-mode analyzer, and microphone noise-floor diagnostic engine** built solely with Python `3.12+` and `numpy>=1.26` (zero audio hardware APIs, zero network access).

Repository: [https://github.com/3090568928-hub/AcousticProbe](https://github.com/3090568928-hub/AcousticProbe)

## Key Capabilities

- **`gen-sweep`**: Farina exponential sine sweep (ESS) + analytic inverse filter WAV writer across 7 channel modes (`mono`, `left`, `right`, `center`, `tri-seq`, `tri-3ch`, `bundle`).
- **`measure-delay`**: Kirkeby regularized FFT deconvolution + band-limited GCC-PHAT with 8× sinc sub-sample interpolation (`0.00000 ms` synthetic error) and polarity detection.
- **`analyze-room`**: 1/6-octave smoothed frequency response, Schroeder RT60 estimation, `20–300 Hz` room-mode detection, and biquad PEQ cut recommendations.
- **`analyze-mic`**: Silence RMS floor, 50/60 Hz hum prominence, and clipping checks.
- **`report` / `bench-sim`**: Self-contained `#0f172a`/`#162033` inline SVG HTML reports and deterministic digital simulation benchmark.

## CLI & Testing

```bash
pip install -r requirements.txt
python -B acoustic_probe.py bench-sim --out-html ./state/demo.html --out-json ./state/demo.json
python -B acoustic_probe.py gen-sweep --out ./state/sweep.wav --out-inverse ./state/inv.wav --fs 48000 --duration 2.0
python -B acoustic_probe.py measure-delay --ref ./state/sweep.wav --primary ./state/spk1.wav --secondary ./state/spk2.wav
python -B -m unittest discover -s tests -v
```

Security ceilings: `384 kHz`, `16` channels, `14,400,000` frames, `128 MB` WAV, `32 MB` JSON, overwrite refusal, symlink/NTFS reparse-point guards, and XSS-safe SVG HTML reports. Licensed under [MIT](LICENSE).

</details>
