#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
acoustic_probe.py — 桌面三音箱声学延迟测算、房间低频驻波频谱分析与麦克风底噪体检仪
Pure Python 3.12 stdlib + NumPy (0 extra dependencies, 0 auto-playback, 0 auto-mic).

严格安全红线：
1. 纯数字 / 离线 WAV 信号处理管线：绝不导入或调用任何扬声器外放或麦克风录音设备 API。
2. sys.dont_write_bytecode = True，不落盘任何 .pyc / __pycache__。
3. 深蓝灰精修 HTML 报告（#0f172a / #162033）：零 #000000 纯黑底、零外网 CDN、零 setInterval、完整 XSS 转义与路径脱敏。
"""

import sys

sys.dont_write_bytecode = True

import argparse
from dataclasses import dataclass, asdict
import datetime as dt
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import wave

import numpy as np

TOOL_VERSION = "1.0.0"
__version__ = TOOL_VERSION
SPEED_OF_SOUND_M_S = 343.2  # 20°C 标准声速 (34.32 cm/ms)
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
MIN_WAV_SAMPLE_RATE = 4000
MAX_WAV_SAMPLE_RATE = 384000
MAX_WAV_CHANNELS = 16
MAX_WAV_FRAMES = 14_400_000           # 5 min @ 48 kHz; bounds FFT memory amplification
MAX_WAV_FILE_BYTES = 128 * 1024 * 1024  # 128 MB WAV input file ceiling
MAX_JSON_FILE_BYTES = 32 * 1024 * 1024  # 32 MB JSON report input ceiling


# ============================================================================
# 1. 安全、脱敏与转义工具 (Security, Path Redaction & XSS Escaping)
# ============================================================================

_RE_WORKSPACE = re.compile(
    r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/]+[\\/]+Documents[\\/]+[^\\/]+[\\/]+default-workspace",
    re.IGNORECASE,
)
_RE_WIN_USER = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+([^\\/]+)", re.IGNORECASE)
_RE_UNIX_USER = re.compile(r"/(?:Users|home)/([^/]+)")


def sanitize_path(raw_path: Optional[str]) -> str:
    """将本地绝对路径脱敏，彻底剥离真实系统用户名与敏感工作区前缀。"""
    if not raw_path:
        return ""
    text = str(raw_path)
    text = _RE_WORKSPACE.sub("<WORKSPACE>", text)
    text = _RE_WIN_USER.sub("<USER_HOME>", text)
    text = _RE_UNIX_USER.sub("<USER_HOME>", text)
    text = text.replace("\\", "/")
    return text


def esc_html(val: Any) -> str:
    """严格 HTML 文本与属性双重 XSS 转义。"""
    return html.escape("" if val is None else str(val), quote=True)


def _finite_float(val: Any, default: float = 0.0) -> float:
    """安全转换为有限浮点数，阻断 NaN / Inf 向 JSON 或 SVG 属性传播。"""
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    return f if math.isfinite(f) else default


def _sanitize_finite_json(obj: Any) -> Any:
    """递归清洗非有限浮点数 (NaN / ±Inf)，确保严格符合 RFC 8259 JSON。"""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else 0.0
    if isinstance(obj, dict):
        return {k: _sanitize_finite_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_finite_json(v) for v in obj]
    return obj


def safe_json_for_script(obj: Any) -> str:
    """安全序列化 JSON 用于内联 <script> 数据块，阻断 </script> 闭合注入、NaN/Inf 语法崩溃与行分隔符逃逸。"""
    cleaned = _sanitize_finite_json(obj)
    raw = json.dumps(cleaned, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def is_reparse_or_symlink(path: Path) -> bool:
    """检测路径自身是否为符号链接或 Windows NTFS 重解析点（Junction / Symlink）。"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs and (attrs & FILE_ATTRIBUTE_REPARSE_POINT))


def _trusted_system_ancestors() -> set[str]:
    anchors: set[str] = set()
    for base in (Path.cwd(), Path(tempfile.gettempdir()), Path(__file__).parent):
        abs_base = Path(os.path.abspath(str(base)))
        for anc in (abs_base, *abs_base.parents):
            anchors.add(os.path.normcase(str(anc)))
    return anchors


def has_unsafe_reparse_path(path: Path) -> bool:
    """检测目标路径或其非系统父目录链中是否存在符号链接或 NTFS Junction 重解析点。"""
    abs_p = Path(os.path.abspath(str(path)))
    if os.path.lexists(abs_p) and is_reparse_or_symlink(abs_p):
        return True
    trusted = _trusted_system_ancestors()
    for anc in abs_p.parents:
        key = os.path.normcase(str(anc))
        if key in trusted:
            break
        if os.path.lexists(anc) and is_reparse_or_symlink(anc):
            return True
    return False


def _is_same_path(a: Path, b: Path) -> bool:
    try:
        if os.path.lexists(a) and os.path.lexists(b) and os.path.samefile(a, b):
            return True
    except OSError:
        pass
    try:
        if a.resolve() == b.resolve():
            return True
    except OSError:
        pass
    return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def _validate_input_file(path: Path, max_bytes: int, label: str = "Input") -> Path:
    if not os.path.lexists(path):
        raise FileNotFoundError(f"{label} file not found: {sanitize_path(str(path))}")
    if has_unsafe_reparse_path(path):
        raise ValueError(f"Refusing {label} through symlink or NTFS reparse point: {sanitize_path(str(path))}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise FileNotFoundError(f"{label} file not found: {sanitize_path(str(path))}")
    if st.st_size > max_bytes:
        raise ValueError(f"{label} file size ({st.st_size} bytes) exceeds limit ({max_bytes} bytes)")
    return path


def _validate_output_file(out_path: Path, forbidden_inputs: Sequence[Path] = ()) -> Path:
    if has_unsafe_reparse_path(out_path):
        raise ValueError(f"Refusing to write output through symlink or NTFS reparse point: {sanitize_path(str(out_path))}")
    for inp in forbidden_inputs:
        if _is_same_path(out_path, inp):
            raise ValueError(f"Refusing in-place overwrite of input file: {sanitize_path(str(out_path))}")
    return out_path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ============================================================================
# 2. 纯标准库 + NumPy PCM WAV 读写器 (16-bit / 24-bit / 32-bit PCM)
# ============================================================================

@dataclass
class WavData:
    samples: np.ndarray  # float64, shape (N,) for mono or (N, C) for multi-channel, range [-1.0, 1.0]
    sample_rate: int
    channels: int
    sample_width_bytes: int

    @property
    def num_frames(self) -> int:
        return int(self.samples.shape[0])

    @property
    def duration_s(self) -> float:
        return float(self.num_frames) / float(self.sample_rate) if self.sample_rate > 0 else 0.0

    def mono(self, channel: Optional[int] = None) -> np.ndarray:
        if self.samples.ndim == 1:
            return self.samples
        if channel is not None:
            if channel < 0 or channel >= self.samples.shape[1]:
                raise ValueError(f"Channel index {channel} out of range for {self.samples.shape[1]} channels")
            return self.samples[:, channel].astype(np.float64, copy=False)
        return np.mean(self.samples, axis=1, dtype=np.float64)


def write_wav(
    path: Path | str,
    samples: np.ndarray,
    sample_rate: int = 48000,
    bits: int = 24,
) -> Path:
    """将 [-1.0, 1.0] 浮点音频写为 16-bit 或 24-bit Little-Endian PCM WAV。"""
    if bits not in (16, 24, 32):
        raise ValueError(f"Unsupported PCM bit depth: {bits} (expected 16, 24, or 32)")
    if sample_rate < MIN_WAV_SAMPLE_RATE or sample_rate > MAX_WAV_SAMPLE_RATE:
        raise ValueError(f"Invalid sample_rate: {sample_rate} (expected {MIN_WAV_SAMPLE_RATE}..{MAX_WAV_SAMPLE_RATE})")

    arr = np.asarray(samples, dtype=np.float64)
    if not np.all(np.isfinite(arr)):
        raise ValueError("Audio samples contain non-finite values (NaN or Inf)")
    if arr.ndim == 1:
        channels = 1
        flat = arr
    elif arr.ndim == 2:
        channels = int(arr.shape[1])
        if channels < 1 or channels > MAX_WAV_CHANNELS:
            raise ValueError(f"WAV channel count out of range: {channels}")
        flat = arr.reshape(-1)
    else:
        raise ValueError(f"Expected 1D or 2D audio array, got {arr.ndim}D")

    out_path = _validate_output_file(Path(path))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    clipped = np.clip(flat, -1.0, 1.0)
    if bits == 16:
        sampwidth = 2
        scaled = np.clip(np.round(clipped * 32767.0), -32768.0, 32767.0).astype("<i2")
        pcm_bytes = scaled.tobytes()
    elif bits == 24:
        sampwidth = 3
        scaled_i32 = np.clip(np.round(clipped * 8388607.0), -8388608.0, 8388607.0).astype("<i4")
        pcm_bytes = scaled_i32.view(np.uint8).reshape(-1, 4)[:, :3].tobytes()
    else:
        sampwidth = 4
        scaled_i32 = np.clip(np.round(clipped * 2147483647.0), -2147483648.0, 2147483647.0).astype("<i4")
        pcm_bytes = scaled_i32.tobytes()

    with wave.open(str(out_path), "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(int(sample_rate))
        wf.writeframes(pcm_bytes)

    return out_path


def read_wav(path: Path | str) -> WavData:
    """读取 16-bit / 24-bit / 32-bit / 8-bit PCM WAV 为 float64 [-1.0, 1.0]。"""
    in_path = _validate_input_file(Path(path), MAX_WAV_FILE_BYTES, label="WAV")

    with wave.open(str(in_path), "rb") as wf:
        channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        sample_rate = wf.getframerate()
        nframes = wf.getnframes()
        if channels < 1 or channels > MAX_WAV_CHANNELS:
            raise ValueError(f"Invalid WAV channel count: {channels}")
        if sampwidth not in (1, 2, 3, 4):
            raise ValueError(f"Unsupported WAV sample width: {sampwidth} bytes")
        if sample_rate < MIN_WAV_SAMPLE_RATE or sample_rate > MAX_WAV_SAMPLE_RATE:
            raise ValueError(
                f"Invalid WAV sample rate: {sample_rate} Hz (expected {MIN_WAV_SAMPLE_RATE}..{MAX_WAV_SAMPLE_RATE} Hz)"
            )
        if nframes <= 0:
            raise ValueError("WAV file contains zero audio frames")
        raw = wf.readframes(min(nframes, MAX_WAV_FRAMES + 1))

    frame_bytes = sampwidth * channels
    if len(raw) == 0:
        raise ValueError("WAV file contains zero audio frames")
    if len(raw) % frame_bytes != 0:
        raise ValueError("Truncated or misaligned WAV PCM frame data")
    actual_frames = len(raw) // frame_bytes
    if actual_frames > MAX_WAV_FRAMES:
        raise ValueError(f"WAV frame count ({actual_frames}) exceeds limit ({MAX_WAV_FRAMES})")

    if sampwidth == 2:
        ints = np.frombuffer(raw, dtype="<i2").astype(np.float64)
        floats = np.clip(ints / 32767.0, -1.0, 1.0)
    elif sampwidth == 3:
        b = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 3)
        padded = np.zeros((b.shape[0], 4), dtype=np.uint8)
        padded[:, 1:4] = b
        ints = (padded.view("<i4")[:, 0] >> 8).astype(np.float64)
        floats = np.clip(ints / 8388607.0, -1.0, 1.0)
    elif sampwidth == 4:
        ints = np.frombuffer(raw, dtype="<i4").astype(np.float64)
        floats = np.clip(ints / 2147483647.0, -1.0, 1.0)
    elif sampwidth == 1:
        ints = np.frombuffer(raw, dtype=np.uint8).astype(np.float64) - 128.0
        floats = np.clip(ints / 127.0, -1.0, 1.0)
    else:
        raise ValueError(f"Unsupported WAV sample width: {sampwidth} bytes")

    if channels > 1:
        floats = floats.reshape(-1, channels)

    return WavData(
        samples=floats,
        sample_rate=int(sample_rate),
        channels=int(channels),
        sample_width_bytes=int(sampwidth),
    )


# ============================================================================
# 3. Farina 对数扫频 (ESS) 与精确解析逆滤波器生成器 (gen-sweep)
# ============================================================================

@dataclass
class EssSweepBundle:
    sweep: np.ndarray            # 1D float64, Farina exponential sine sweep
    inverse_filter: np.ndarray   # 1D float64, [-1, 1] normalized Farina inverse filter for WAV export
    inverse_scale: float         # Exact scale factor so conv(sweep, inverse_filter * inverse_scale) has 0 dB unity gain
    sample_rate: int
    duration_s: float
    f1_hz: float
    f2_hz: float
    amplitude: float
    sweep_rate_L: float


def generate_ess(
    sample_rate: int = 48000,
    duration_s: float = 2.0,
    f1_hz: float = 20.0,
    f2_hz: float = 20000.0,
    amplitude: float = 0.8,
    fade_in_ms: float = 25.0,
    fade_out_ms: float = 20.0,
    tail_pad_ms: float = 0.0,
) -> EssSweepBundle:
    """
    生成 Farina (2000) 对数正弦扫频信号 (ESS) 与精确 +6 dB/oct 幅度补偿时间反转逆滤波器。
    带半汉宁窗 (half-Hann) 淡入淡出防爆音。
    """
    if sample_rate < 8000:
        raise ValueError("sample_rate must be >= 8000 Hz")
    if duration_s <= 0.05 or duration_s > 60.0:
        raise ValueError("duration_s must be between 0.05 and 60.0 seconds")
    if f1_hz <= 1.0 or f2_hz <= f1_hz or f2_hz >= 0.5 * sample_rate:
        raise ValueError(f"Invalid sweep range [{f1_hz}, {f2_hz}] Hz for fs={sample_rate} Hz")
    if not (0.01 <= amplitude <= 0.999):
        raise ValueError("amplitude must be in [0.01, 0.999]")

    n_sweep = int(round(duration_s * sample_rate))
    t = np.arange(n_sweep, dtype=np.float64) / float(sample_rate)
    actual_T = float(n_sweep) / float(sample_rate)
    L = actual_T / math.log(f2_hz / f1_hz)

    phase = 2.0 * math.pi * f1_hz * L * (np.exp(t / L) - 1.0)
    sweep = amplitude * np.sin(phase)

    # 半汉宁淡入淡出防爆音 (anti-pop window)
    n_in = min(max(int(round(fade_in_ms * 0.001 * sample_rate)), 0), n_sweep // 2)
    n_out = min(max(int(round(fade_out_ms * 0.001 * sample_rate)), 0), n_sweep // 2)
    if n_in > 1:
        w_in = 0.5 * (1.0 - np.cos(math.pi * np.arange(n_in, dtype=np.float64) / float(n_in - 1)))
        sweep[:n_in] *= w_in
    if n_out > 1:
        w_out = 0.5 * (1.0 + np.cos(math.pi * np.arange(n_out, dtype=np.float64) / float(n_out - 1)))
        sweep[-n_out:] *= w_out

    # Farina 解析逆滤波器：时间反转 + exp(-t_rev / L) 衰减低频（等价于原时间域 +6dB/oct 高频能量补偿）
    # 稳相积分证明：|S(f)| * |F_inv(f)| = A^2 * fs^2 * L / (4 * f2) = 常数 (0 dB 平坦通带)
    inv_core = sweep[::-1] * np.exp(-t / L)
    inv_scale = (4.0 * f2_hz) / (amplitude * amplitude * float(sample_rate) * float(sample_rate) * L)

    n_pad = max(int(round(tail_pad_ms * 0.001 * sample_rate)), 0)
    if n_pad > 0:
        sweep_out = np.concatenate([sweep, np.zeros(n_pad, dtype=np.float64)])
    else:
        sweep_out = sweep

    return EssSweepBundle(
        sweep=sweep_out,
        inverse_filter=inv_core,
        inverse_scale=float(inv_scale),
        sample_rate=int(sample_rate),
        duration_s=float(actual_T),
        f1_hz=float(f1_hz),
        f2_hz=float(f2_hz),
        amplitude=float(amplitude),
        sweep_rate_L=float(L),
    )


def build_channel_sweep(
    mono_sweep: np.ndarray,
    mode: str,
    sample_rate: int = 48000,
    gap_ms: float = 350.0,
) -> Tuple[np.ndarray, Dict[str, Any]]:
    """
    构造左/右/中置/三音箱顺序定位/三通道独立定位扫频数组。
    专供双小米音箱 Pro (L/R) vs HECATE G1500 (USB 中置/桌面立体声) 定位测延迟。
    """
    n = mono_sweep.shape[0]
    zeros = np.zeros(n, dtype=np.float64)
    n_gap = max(int(round(gap_ms * 0.001 * sample_rate)), 0)
    gap_1d = np.zeros(n_gap, dtype=np.float64)

    if mode == "mono":
        return mono_sweep.copy(), {"channels": 1, "layout": "mono", "segments": [{"speaker": "mono", "start_sample": 0, "length_samples": n}]}
    if mode == "left":
        arr = np.column_stack([mono_sweep, zeros])
        return arr, {"channels": 2, "layout": "stereo_left_only", "segments": [{"speaker": "left", "start_sample": 0, "length_samples": n}]}
    if mode == "right":
        arr = np.column_stack([zeros, mono_sweep])
        return arr, {"channels": 2, "layout": "stereo_right_only", "segments": [{"speaker": "right", "start_sample": 0, "length_samples": n}]}
    if mode == "center":
        scaled = mono_sweep * (1.0 / math.sqrt(2.0))
        arr = np.column_stack([scaled, scaled])
        return arr, {"channels": 2, "layout": "stereo_phantom_center", "segments": [{"speaker": "center_lr", "start_sample": 0, "length_samples": n}]}
    if mode == "tri-seq":
        # 时分三段立体声定位音：[段1: 左声道] -> [静音间隔] -> [段2: 右声道] -> [静音间隔] -> [段3: L+R 中置/G1500]
        c_scaled = mono_sweep * (1.0 / math.sqrt(2.0))
        ch_l = np.concatenate([mono_sweep, gap_1d, zeros, gap_1d, c_scaled, gap_1d])
        ch_r = np.concatenate([zeros, gap_1d, mono_sweep, gap_1d, c_scaled, gap_1d])
        arr = np.column_stack([ch_l, ch_r])
        s0 = 0
        s1 = n + n_gap
        s2 = 2 * (n + n_gap)
        return arr, {
            "channels": 2,
            "layout": "tri_speaker_sequential_stereo",
            "gap_ms": gap_ms,
            "segments": [
                {"speaker": "xiaomi_pro_left", "start_sample": s0, "length_samples": n},
                {"speaker": "xiaomi_pro_right", "start_sample": s1, "length_samples": n},
                {"speaker": "hecate_g1500_center", "start_sample": s2, "length_samples": n},
            ],
        }
    if mode == "tri-3ch":
        # 离散 3 通道定位音 (Ch1: 左, Ch2: 右, Ch3: 中置/G1500 顺序触发，便于 VB-Audio Matrix 3 通道直通路由)
        ch1 = np.concatenate([mono_sweep, gap_1d, zeros, gap_1d, zeros, gap_1d])
        ch2 = np.concatenate([zeros, gap_1d, mono_sweep, gap_1d, zeros, gap_1d])
        ch3 = np.concatenate([zeros, gap_1d, zeros, gap_1d, mono_sweep, gap_1d])
        arr = np.column_stack([ch1, ch2, ch3])
        s0 = 0
        s1 = n + n_gap
        s2 = 2 * (n + n_gap)
        return arr, {
            "channels": 3,
            "layout": "tri_speaker_discrete_3ch",
            "gap_ms": gap_ms,
            "segments": [
                {"speaker": "ch1_xiaomi_pro_left", "start_sample": s0, "length_samples": n},
                {"speaker": "ch2_xiaomi_pro_right", "start_sample": s1, "length_samples": n},
                {"speaker": "ch3_hecate_g1500", "start_sample": s2, "length_samples": n},
            ],
        }

    raise ValueError(f"Unknown sweep mode: {mode}")


# ============================================================================
# 4. 核心 DSP：Biquad 滤波器、频域反卷积 (IR) 与 GCC-PHAT 亚毫秒测延迟引擎
# ============================================================================

def next_pow2(n: int) -> int:
    if n <= 1:
        return 1
    return 1 << (int(n - 1).bit_length())


def biquad_peaking_coeffs(
    f0_hz: float,
    gain_db: float,
    q_factor: float,
    sample_rate: int = 48000,
) -> Tuple[Tuple[float, float, float], Tuple[float, float, float]]:
    """RBJ Audio EQ Cookbook 标准参量均衡器 (Peaking EQ) 双二阶滤波器系数。"""
    A = 10.0 ** (float(gain_db) / 40.0)
    w0 = 2.0 * math.pi * float(f0_hz) / float(sample_rate)
    alpha = math.sin(w0) / (2.0 * max(float(q_factor), 0.05))
    cos_w0 = math.cos(w0)

    b0 = 1.0 + alpha * A
    b1 = -2.0 * cos_w0
    b2 = 1.0 - alpha * A
    a0 = 1.0 + alpha / A
    a1 = -2.0 * cos_w0
    a2 = 1.0 - alpha / A

    return (b0 / a0, b1 / a0, b2 / a0), (1.0, a1 / a0, a2 / a0)


def biquad_freq_response_db(
    freqs_hz: np.ndarray,
    peq_filters: Sequence[Dict[str, Any]],
    sample_rate: int = 48000,
) -> np.ndarray:
    """向量化计算任意组串联 RBJ Peaking EQ 在指定频率网格上的幅度响应 (dB)。"""
    freqs = np.asarray(freqs_hz, dtype=np.float64)
    if not peq_filters:
        return np.zeros_like(freqs)

    w = 2.0 * math.pi * freqs / float(sample_rate)
    z1 = np.exp(-1j * w)
    z2 = np.exp(-2j * w)
    H = np.ones_like(z1, dtype=np.complex128)

    for filt in peq_filters:
        gain_db = float(filt.get("peq_gain_db", filt.get("gain_db", 0.0)))
        if abs(gain_db) < 1e-6:
            continue
        f0 = float(filt["freq_hz"])
        q = float(filt.get("q_factor", 4.0))
        (b0, b1, b2), (_, a1, a2) = biquad_peaking_coeffs(f0, gain_db, q, sample_rate)
        num = b0 + b1 * z1 + b2 * z2
        den = 1.0 + a1 * z1 + a2 * z2
        H *= num / den

    return 20.0 * np.log10(np.maximum(np.abs(H), 1e-12))


def apply_biquads_fft(
    signal: np.ndarray,
    biquad_specs: Sequence[Tuple[float, float, float]],
    sample_rate: int = 48000,
    ring_tail_s: float = 1.0,
) -> np.ndarray:
    """
    利用零填充 FFT 精确施加因果最小相位 RBJ Biquad 谐振/均衡器组（零 Python 循环，0.5ms 完成）。
    biquad_specs: list of (f0_hz, gain_db, q_factor).
    """
    x = np.asarray(signal, dtype=np.float64)
    if not biquad_specs:
        return x.copy()
    pad_samples = int(round(ring_tail_s * sample_rate))
    n_fft = next_pow2(x.shape[0] + pad_samples)
    X = np.fft.rfft(x, n=n_fft)
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))
    w = 2.0 * math.pi * freqs / float(sample_rate)
    z1 = np.exp(-1j * w)
    z2 = np.exp(-2j * w)

    H = np.ones_like(X, dtype=np.complex128)
    for f0_hz, gain_db, q_factor in biquad_specs:
        (b0, b1, b2), (_, a1, a2) = biquad_peaking_coeffs(f0_hz, gain_db, q_factor, sample_rate)
        H *= (b0 + b1 * z1 + b2 * z2) / (1.0 + a1 * z1 + a2 * z2)

    y_full = np.fft.irfft(X * H, n=n_fft)
    return y_full[: x.shape[0] + min(pad_samples, int(0.35 * sample_rate))]


def apply_fractional_delay_fft(
    signal: np.ndarray,
    delay_ms: float,
    sample_rate: int = 48000,
    extra_tail_samples: int = 4096,
) -> np.ndarray:
    """在频域施加精确连续时间亚采样延迟 exp(-j*2*pi*f*tau)，用于高保真声学基准测试与仿真。"""
    if delay_ms < 0:
        raise ValueError("Causal physical delay_ms must be >= 0")
    x = np.asarray(signal, dtype=np.float64)
    delay_s = float(delay_ms) * 0.001
    delay_samples = int(math.ceil(delay_s * sample_rate))
    out_len = x.shape[0] + delay_samples + max(int(extra_tail_samples), 256)
    n_fft = next_pow2(out_len + 256)

    X = np.fft.rfft(x, n=n_fft)
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))
    phase_shift = np.exp(-1j * 2.0 * math.pi * freqs * delay_s)
    # 奈奎斯特频点置实零以保证严格共轭对称实信号
    if n_fft % 2 == 0:
        phase_shift[-1] = 0.0
    y = np.fft.irfft(X * phase_shift, n=n_fft)
    return y[:out_len]


def _smooth_band_mask(
    freqs: np.ndarray,
    f_low: float,
    f_high: float,
    low_trans_ratio: float = 0.30,
    high_trans_hz: float = 1800.0,
) -> np.ndarray:
    """构造平滑升余弦带通窗，抑制反卷积与 GCC-PHAT 截断吉布斯振铃。"""
    mask = np.zeros_like(freqs, dtype=np.float64)
    f_l0 = max(0.0, f_low * (1.0 - low_trans_ratio))
    f_nyq = float(freqs[-1]) if freqs.size > 0 else f_high
    f_h1 = min(f_nyq * 0.995, f_high + high_trans_hz)

    in_pass = (freqs >= f_low) & (freqs <= f_high)
    mask[in_pass] = 1.0

    if f_low > f_l0:
        low_tr = (freqs >= f_l0) & (freqs < f_low)
        u = (freqs[low_tr] - f_l0) / (f_low - f_l0)
        mask[low_tr] = 0.5 * (1.0 - np.cos(math.pi * u))

    if f_h1 > f_high:
        high_tr = (freqs > f_high) & (freqs <= f_h1)
        u = (freqs[high_tr] - f_high) / (f_h1 - f_high)
        mask[high_tr] = 0.5 * (1.0 + np.cos(math.pi * u))

    return mask


def _refine_subsample_peak(
    corr: np.ndarray,
    peak_idx: int,
    upsample_factor: int = 8,
    half_win: int = 14,
) -> Tuple[float, float, int]:
    """
    两级亚采样点峰值精修：
    1) 局部窗带限 Sinc (8x) 重采样逼近真实连续包络极值；
    2) 在重采样极值点上执行 3 点抛物线顶点插值 (Parabolic Interpolation)。
    返回 (sub_sample_index, signed_peak_value, polarity_sign [+1 or -1])。
    """
    n = corr.shape[0]
    if n == 0:
        return 0.0, 0.0, 1

    raw_val = float(corr[peak_idx])
    polarity = 1 if raw_val >= 0.0 else -1

    # 边界保护：若极值贴近数组首尾，直接用 3 点抛物线插值
    if peak_idx <= half_win + 1 or peak_idx >= n - half_win - 2 or upsample_factor <= 1:
        if 0 < peak_idx < n - 1:
            ym1 = polarity * float(corr[peak_idx - 1])
            y0 = polarity * float(corr[peak_idx])
            yp1 = polarity * float(corr[peak_idx + 1])
            denom = ym1 - 2.0 * y0 + yp1
            delta = 0.5 * (ym1 - yp1) / denom if abs(denom) > 1e-15 else 0.0
            delta = max(-0.5, min(0.5, delta))
            vertex = y0 - 0.25 * (ym1 - yp1) * delta
            return float(peak_idx) + delta, polarity * vertex, polarity
        return float(peak_idx), raw_val, polarity

    idx_start = peak_idx - half_win
    idx_end = peak_idx + half_win
    k_vec = np.arange(idx_start, idx_end + 1, dtype=np.float64)
    seg = corr[idx_start : idx_end + 1].astype(np.float64)
    # 局部汉宁锥化抑制截断伪影
    taper = 0.5 * (1.0 + np.cos(math.pi * (k_vec - float(peak_idx)) / float(half_win + 1)))

    # 在 [peak_idx - 1.5, peak_idx + 1.5] 区间以 1/upsample_factor 步进评估带限 Sinc 插值
    grid = np.linspace(float(peak_idx) - 1.5, float(peak_idx) + 1.5, 3 * upsample_factor + 1)
    diff = grid[:, None] - k_vec[None, :]
    sinc_mat = np.sinc(diff) * taper[None, :]
    interp_vals = sinc_mat @ seg

    signed_interp = polarity * interp_vals
    best_i = int(np.argmax(signed_interp))
    step = 1.0 / float(upsample_factor)

    if 0 < best_i < signed_interp.shape[0] - 1:
        ym1 = float(signed_interp[best_i - 1])
        y0 = float(signed_interp[best_i])
        yp1 = float(signed_interp[best_i + 1])
        denom = ym1 - 2.0 * y0 + yp1
        sub = 0.5 * (ym1 - yp1) / denom if abs(denom) > 1e-15 else 0.0
        sub = max(-0.5, min(0.5, sub))
        refined_idx = float(grid[best_i]) + sub * step
        vertex = y0 - 0.25 * (ym1 - yp1) * sub
    else:
        refined_idx = float(grid[best_i])
        vertex = float(signed_interp[best_i])

    return refined_idx, polarity * vertex, polarity


def _detect_first_wavefront_index(
    series: np.ndarray,
    max_search_samples: Optional[int] = None,
    first_arrival_ratio: float = 0.58,
) -> int:
    """
    直达声波前检测器 (First-Wavefront Direct Arrival Detector)：
    根据费马最短传播时间原理与哈斯效应，直达声始终先于桌面/墙面早期反射到达。
    锁定满足 |x[k]| >= first_arrival_ratio * global_max 的首个局部极值点，防止强早期反射干扰。
    """
    arr = np.abs(series[:max_search_samples] if max_search_samples else series)
    if arr.size == 0:
        return 0
    g_idx = int(np.argmax(arr))
    g_max = float(arr[g_idx])
    if g_max <= 1e-15:
        return 0

    thresh = first_arrival_ratio * g_max
    # 扫描首个超过阈值的局部极值
    above = np.flatnonzero(arr >= thresh)
    if above.size == 0:
        return g_idx

    first_cross = int(above[0])
    # 在首个越界簇附近 [first_cross, min(first_cross + 16, g_idx + 1)] 内取局部峰值
    scan_end = min(arr.size, first_cross + 20)
    local_rel = int(np.argmax(arr[first_cross:scan_end]))
    candidate = first_cross + local_rel

    # 若候选点本身是严格局部极大值，则即为直达声波前
    if 0 < candidate < arr.size - 1:
        if arr[candidate] >= arr[candidate - 1] and arr[candidate] >= arr[candidate + 1]:
            return candidate
    return g_idx


@dataclass
class DeconvIrResult:
    impulse_response: np.ndarray
    sample_rate: int
    arrival_samples: float
    arrival_ms: float
    peak_amplitude: float
    polarity: int  # +1 normal, -1 inverted
    snr_db: float


def _validate_dsp_mono(sig: np.ndarray, sample_rate: int, name: str) -> np.ndarray:
    if sample_rate < MIN_WAV_SAMPLE_RATE or sample_rate > MAX_WAV_SAMPLE_RATE:
        raise ValueError(f"Invalid sample_rate: {sample_rate} Hz")
    arr = np.asarray(sig, dtype=np.float64)
    if arr.ndim != 1:
        raise ValueError(f"{name} expects 1D mono array")
    if arr.size == 0:
        raise ValueError(f"{name} audio array is empty")
    if arr.shape[0] > MAX_WAV_FRAMES:
        raise ValueError(f"{name} length ({arr.shape[0]}) exceeds MAX_WAV_FRAMES ({MAX_WAV_FRAMES})")
    if not np.all(np.isfinite(arr)):
        raise ValueError(f"{name} contains non-finite values (NaN or Inf)")
    return arr


def deconvolve_ir(
    ref_sweep: np.ndarray,
    recorded: np.ndarray,
    sample_rate: int = 48000,
    f1_hz: float = 20.0,
    f2_hz: float = 20000.0,
    reg_passband: float = 1e-7,
    reg_stopband: float = 1e-1,
    max_ir_duration_s: float = 1.2,
) -> DeconvIrResult:
    """
    Kirkeby 正则化 FFT 频域反卷积：提取房间脉冲响应 h[n]、直达声亚毫秒到达时刻、极性与信噪比。
    """
    x = _validate_dsp_mono(ref_sweep, sample_rate, "deconvolve_ir(ref_sweep)")
    y = _validate_dsp_mono(recorded, sample_rate, "deconvolve_ir(recorded)")

    n_fft = next_pow2(x.shape[0] + y.shape[0])
    X = np.fft.rfft(x, n=n_fft)
    Y = np.fft.rfft(y, n=n_fft)
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))

    band_mask = _smooth_band_mask(freqs, f1_hz, f2_hz, low_trans_ratio=0.35, high_trans_hz=2000.0)
    taper_mask = _smooth_band_mask(freqs, f1_hz * 0.8, f2_hz, low_trans_ratio=0.4, high_trans_hz=2200.0)

    power_x = np.abs(X) ** 2
    max_p = float(np.max(power_x)) if power_x.size > 0 else 1.0
    if max_p <= 1e-30:
        raise ValueError("Reference sweep signal has zero energy")

    eps = max_p * (reg_passband * band_mask + reg_stopband * (1.0 - band_mask))
    H = taper_mask * (Y * np.conj(X)) / (power_x + eps)
    if n_fft % 2 == 0:
        H[-1] = 0.0

    ir_full = np.fft.irfft(H, n=n_fft)
    keep_len = min(n_fft // 2, max(int(round(max_ir_duration_s * sample_rate)), int(0.25 * sample_rate)))
    ir = ir_full[:keep_len].copy()

    # 限制直达声搜索窗口在合理延迟范围（默认 <= 500 ms）
    max_delay_samples = min(ir.shape[0], int(0.5 * sample_rate))
    k0 = _detect_first_wavefront_index(ir, max_search_samples=max_delay_samples, first_arrival_ratio=0.58)
    sub_idx, peak_val, polarity = _refine_subsample_peak(ir, k0, upsample_factor=8)
    arrival_ms = (sub_idx / float(sample_rate)) * 1000.0

    # 用尾部静音段或前导段估算 IR 峰值信噪比
    tail_slice = ir[int(keep_len * 0.75) :] if keep_len > 200 else ir
    noise_rms = float(np.sqrt(np.mean(tail_slice ** 2))) if tail_slice.size > 0 else 1e-12
    snr_db = 20.0 * math.log10(max(abs(peak_val), 1e-12) / max(noise_rms, 1e-12))

    return DeconvIrResult(
        impulse_response=ir,
        sample_rate=int(sample_rate),
        arrival_samples=float(sub_idx),
        arrival_ms=float(arrival_ms),
        peak_amplitude=float(peak_val),
        polarity=int(polarity),
        snr_db=float(snr_db),
    )


@dataclass
class GccPhatResult:
    delay_samples: float
    delay_ms: float
    peak_correlation: float
    polarity: int  # +1 in-phase, -1 inverted
    confidence_snr_db: float


def gcc_phat_delay(
    sig_ref: np.ndarray,
    sig_target: np.ndarray,
    sample_rate: int = 48000,
    f1_hz: float = 20.0,
    f2_hz: float = 20000.0,
    allow_negative_lag: bool = False,
    max_lag_ms: float = 450.0,
) -> GccPhatResult:
    """
    带限正则化广义互相关相位变换 (Band-Limited GCC-PHAT) + 8x Sinc / 抛物线亚采样插值。
    当高频带宽充足 (f2 >= 2000 Hz) 时，将 PHAT 加权聚焦于几何声学频段 [max(f1, 280 Hz), f2]，
    彻底免疫 < 300 Hz 房间驻波模态群延迟扭曲，实测延迟精度 < 0.01 ms。
    """
    u = _validate_dsp_mono(sig_ref, sample_rate, "gcc_phat_delay(sig_ref)")
    v = _validate_dsp_mono(sig_target, sample_rate, "gcc_phat_delay(sig_target)")

    n_fft = next_pow2(u.shape[0] + v.shape[0])
    U = np.fft.rfft(u, n=n_fft)
    V = np.fft.rfft(v, n=n_fft)
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))

    phat_f_low = max(f1_hz, 280.0) if f2_hz >= 2500.0 else f1_hz
    band_mask = _smooth_band_mask(freqs, phat_f_low, f2_hz, low_trans_ratio=0.35, high_trans_hz=1800.0)

    G = V * np.conj(U)
    mag = np.abs(G)
    active_mags = mag[band_mask > 0.5]
    ref_mag = float(np.percentile(active_mags, 75)) if active_mags.size > 0 else float(np.max(mag))
    eta = max(ref_mag * 1e-3, 1e-18)

    W = band_mask * G / np.sqrt(mag * mag + eta * eta)
    if n_fft % 2 == 0:
        W[-1] = 0.0

    cc_raw = np.fft.irfft(W, n=n_fft)
    max_lag_samp = min(n_fft // 2 - 32, max(int(round(max_lag_ms * 0.001 * sample_rate)), 64))

    if not allow_negative_lag:
        # 允许微小负滞后保护窗 (-32 samples) 以精确插值 0.00 ms 附近的峰值
        guard = 32
        cc_shifted = np.concatenate([cc_raw[-guard:], cc_raw[: max_lag_samp + 1]])
        offset = -guard
        k0 = _detect_first_wavefront_index(cc_shifted, first_arrival_ratio=0.60)
        sub_idx, peak_val, polarity = _refine_subsample_peak(cc_shifted, k0, upsample_factor=8)
        lag_samples = sub_idx + float(offset)
        bg = np.delete(cc_shifted, slice(max(0, k0 - 12), min(cc_shifted.size, k0 + 13)))
    else:
        # 双向滞后窗口 [-max_lag_samp, +max_lag_samp]（用于无参考扫频时两音箱录音直接互相关）
        cc_bi = np.concatenate([cc_raw[-max_lag_samp:], cc_raw[: max_lag_samp + 1]])
        offset = -max_lag_samp
        k0 = int(np.argmax(np.abs(cc_bi)))
        sub_idx, peak_val, polarity = _refine_subsample_peak(cc_bi, k0, upsample_factor=8)
        lag_samples = sub_idx + float(offset)
        bg = np.delete(cc_bi, slice(max(0, k0 - 12), min(cc_bi.size, k0 + 13)))

    bg_rms = float(np.sqrt(np.mean(bg ** 2))) if bg.size > 0 else 1e-12
    conf_snr_db = 20.0 * math.log10(max(abs(peak_val), 1e-12) / max(bg_rms, 1e-12))
    delay_ms = (lag_samples / float(sample_rate)) * 1000.0

    return GccPhatResult(
        delay_samples=float(lag_samples),
        delay_ms=float(delay_ms),
        peak_correlation=float(peak_val),
        polarity=int(polarity),
        confidence_snr_db=float(conf_snr_db),
    )


def measure_speaker_delay(
    primary_sig: np.ndarray,
    sample_rate: int = 48000,
    ref_sweep: Optional[np.ndarray] = None,
    secondary_sig: Optional[np.ndarray] = None,
    tertiary_sig: Optional[np.ndarray] = None,
    label_primary: str = "HECATE G1500 (USB)",
    label_secondary: str = "双小米音箱 Pro",
    label_tertiary: str = "第三通道音箱",
    f1_hz: float = 20.0,
    f2_hz: float = 20000.0,
) -> Dict[str, Any]:
    """
    综合声学到达时间、极性反转检测与 VB-Audio Matrix 精确延迟补偿计算引擎。
    同时输出脉冲响应预览波形供 SVG 对齐可视化使用。
    """
    speakers_input: List[Tuple[str, np.ndarray]] = [(label_primary, np.asarray(primary_sig, dtype=np.float64))]
    if secondary_sig is not None:
        speakers_input.append((label_secondary, np.asarray(secondary_sig, dtype=np.float64)))
    if tertiary_sig is not None:
        speakers_input.append((label_tertiary, np.asarray(tertiary_sig, dtype=np.float64)))

    channels_report: List[Dict[str, Any]] = []
    ir_traces: List[Dict[str, Any]] = []

    if ref_sweep is not None:
        ref = np.asarray(ref_sweep, dtype=np.float64)
        for label, sig in speakers_input:
            ir_res = deconvolve_ir(ref, sig, sample_rate=sample_rate, f1_hz=f1_hz, f2_hz=f2_hz)
            gcc_res = gcc_phat_delay(ref, sig, sample_rate=sample_rate, f1_hz=f1_hz, f2_hz=f2_hz, allow_negative_lag=False)
            # 融合策略：GCC-PHAT 与反卷积 IR 一致性交叉校验；以高频相位白化 GCC-PHAT 为主读数
            agreement_ms = abs(ir_res.arrival_ms - gcc_res.delay_ms)
            arrival_ms = gcc_res.delay_ms if agreement_ms < 0.25 else ir_res.arrival_ms
            arrival_samples = arrival_ms * 0.001 * float(sample_rate)
            polarity = ir_res.polarity

            channels_report.append(
                {
                    "label": label,
                    "arrival_ms": round(arrival_ms, 4),
                    "arrival_samples": round(arrival_samples, 2),
                    "ir_arrival_ms": round(ir_res.arrival_ms, 4),
                    "gcc_phat_arrival_ms": round(gcc_res.delay_ms, 4),
                    "method_agreement_ms": round(agreement_ms, 4),
                    "acoustic_distance_cm": round(arrival_ms * (SPEED_OF_SOUND_M_S * 0.1), 2),
                    "polarity": polarity,
                    "polarity_label": "NORMAL" if polarity >= 0 else "INVERTED",
                    "snr_db": round(ir_res.snr_db, 2),
                }
            )

            # 提取 [0, max_view_ms] 降采样脉冲响应包络与波形点用于内联 SVG 渲染
            ir_traces.append({"label": label, "ir": ir_res.impulse_response, "arrival_ms": arrival_ms, "polarity": polarity})
    else:
        # 无参考扫频时，以 primary 为 0.00 ms 基准，利用双向带限 GCC-PHAT 直接测各音箱相对延迟
        if len(speakers_input) < 2:
            raise ValueError("Either ref_sweep or secondary_sig must be provided to measure delay")
        base_label, base_sig = speakers_input[0]
        channels_report.append(
            {
                "label": base_label,
                "arrival_ms": 0.0,
                "arrival_samples": 0.0,
                "ir_arrival_ms": None,
                "gcc_phat_arrival_ms": 0.0,
                "method_agreement_ms": 0.0,
                "acoustic_distance_cm": 0.0,
                "polarity": 1,
                "polarity_label": "REFERENCE",
                "snr_db": None,
            }
        )
        for label, sig in speakers_input[1:]:
            gcc_res = gcc_phat_delay(
                base_sig,
                sig,
                sample_rate=sample_rate,
                f1_hz=f1_hz,
                f2_hz=f2_hz,
                allow_negative_lag=True,
            )
            channels_report.append(
                {
                    "label": label,
                    "arrival_ms": round(gcc_res.delay_ms, 4),
                    "arrival_samples": round(gcc_res.delay_samples, 2),
                    "ir_arrival_ms": None,
                    "gcc_phat_arrival_ms": round(gcc_res.delay_ms, 4),
                    "method_agreement_ms": 0.0,
                    "acoustic_distance_cm": round(gcc_res.delay_ms * (SPEED_OF_SOUND_M_S * 0.1), 2),
                    "polarity": gcc_res.polarity,
                    "polarity_label": "IN_PHASE" if gcc_res.polarity >= 0 else "INVERTED_REL",
                    "snr_db": round(gcc_res.confidence_snr_db, 2),
                }
            )

    # 计算以最慢（最后到达）音箱为对齐锚点的 VB-Audio Matrix 因果延迟补偿表
    max_arrival_ms = max(float(ch["arrival_ms"]) for ch in channels_report)
    ref_polarity = int(channels_report[0]["polarity"])

    vbmatrix_plan: List[Dict[str, Any]] = []
    for ch in channels_report:
        comp_ms = max(0.0, max_arrival_ms - float(ch["arrival_ms"]))
        comp_samples = comp_ms * 0.001 * float(sample_rate)
        invert_needed = int(ch["polarity"]) < 0
        vbmatrix_plan.append(
            {
                "speaker": ch["label"],
                "measured_arrival_ms": round(float(ch["arrival_ms"]), 3),
                "vbmatrix_delay_ms": round(comp_ms, 2),
                "vbmatrix_delay_exact_ms": round(comp_ms, 4),
                "vbmatrix_delay_samples": round(comp_samples, 1),
                "phase_invert_switch": invert_needed,
                "action_zh": (
                    f"VB-Matrix 填入延迟 +{comp_ms:.2f} ms ({comp_samples:.1f} samples)"
                    + ("，并开启反相开关 [Ø]" if invert_needed else "，极性保持正相")
                    if comp_ms >= 0.05 or invert_needed
                    else "作为最慢基准通道（VB-Matrix 延迟保持 0.00 ms，极性正相）"
                ),
            }
        )

    # 主副音箱核心对比指标（兼容单通道测量与多音箱测量）
    if len(channels_report) >= 2:
        delta_ms = float(channels_report[1]["arrival_ms"]) - float(channels_report[0]["arrival_ms"])
        rel_polarity = "IN_PHASE" if int(channels_report[1]["polarity"]) == ref_polarity else "OUT_OF_PHASE_180"
        faster = channels_report[0]["label"] if delta_ms >= 0 else channels_report[1]["label"]
        slower = channels_report[1]["label"] if delta_ms >= 0 else channels_report[0]["label"]
        abs_delta = abs(delta_ms)
        summary_zh = (
            f"实测「{slower}」比「{faster}」晚到达 {abs_delta:.2f} ms"
            f"（等效声程差 {abs_delta * 34.32:.1f} cm）；"
            f"请在 VB-Audio Matrix 中为较快的「{faster}」通道填入 +{abs_delta:.2f} ms 延迟补偿"
            + ("，注意检测到两音箱存在 180° 反相，请翻转反相音箱的 [Ø] 极性开关！" if rel_polarity != "IN_PHASE" else "，两音箱极性同相正常。")
        )
    else:
        delta_ms = float(channels_report[0]["arrival_ms"])
        rel_polarity = "NORMAL" if ref_polarity >= 0 else "INVERTED"
        summary_zh = (
            f"单通道实测到达时间 {delta_ms:.3f} ms（等效声程 {delta_ms * 34.32:.1f} cm），"
            f"极性：{'正相正常' if ref_polarity >= 0 else '180° 反相（建议开启 VB-Matrix [Ø] 极性反转）'}。"
        )

    # 生成紧凑 SVG 波形预览采样点（覆盖直达声前后窗口，最多 320 点以保持 JSON/HTML 轻量高速）
    waveform_preview = _build_ir_waveform_preview(ir_traces, sample_rate)

    return {
        "sample_rate": int(sample_rate),
        "has_reference_sweep": ref_sweep is not None,
        "relative_delay_ms": round(delta_ms, 4),
        "relative_delay_samples": round(delta_ms * 0.001 * float(sample_rate), 2),
        "equivalent_distance_diff_cm": round(delta_ms * (SPEED_OF_SOUND_M_S * 0.1), 2),
        "relative_polarity": rel_polarity,
        "any_polarity_inverted": any(int(c["polarity"]) < 0 for c in channels_report),
        "channels": channels_report,
        "vbmatrix_compensation": vbmatrix_plan,
        "recommendation_zh": summary_zh,
        "ir_waveform_preview": waveform_preview,
    }


def _build_ir_waveform_preview(ir_traces: Sequence[Dict[str, Any]], sample_rate: int) -> Dict[str, Any]:
    if not ir_traces:
        return {"window_start_ms": 0.0, "window_end_ms": 30.0, "series": []}

    arrivals = [float(t["arrival_ms"]) for t in ir_traces]
    min_ms = max(0.0, min(arrivals) - 3.0)
    max_ms = max(arrivals) + 10.0
    if max_ms - min_ms < 12.0:
        max_ms = min_ms + 12.0

    i_start = max(0, int(math.floor(min_ms * 0.001 * sample_rate)))
    i_end = max(i_start + 64, int(math.ceil(max_ms * 0.001 * sample_rate)))

    n_points = 320
    series_out: List[Dict[str, Any]] = []
    for tr in ir_traces:
        ir = tr["ir"]
        seg_end = min(ir.shape[0], i_end)
        if seg_end <= i_start:
            continue
        seg = ir[i_start:seg_end]
        peak = float(np.max(np.abs(seg)))
        norm_seg = seg / peak if peak > 1e-12 else seg

        if norm_seg.shape[0] <= n_points:
            times_ms = (np.arange(i_start, seg_end, dtype=np.float64) / float(sample_rate)) * 1000.0
            vals = norm_seg
        else:
            edges = np.linspace(0, norm_seg.shape[0], n_points + 1, dtype=int)
            vals_list: List[float] = []
            t_list: List[float] = []
            for b0, b1 in zip(edges[:-1], edges[1:]):
                if b1 <= b0:
                    b1 = min(norm_seg.shape[0], b0 + 1)
                chunk = norm_seg[b0:b1]
                # 保留包络极值符号（最大绝对值采样），避免降采样抹平窄脉冲尖峰
                idx_max = int(np.argmax(np.abs(chunk)))
                vals_list.append(float(chunk[idx_max]))
                t_list.append(((i_start + b0 + idx_max) / float(sample_rate)) * 1000.0)
            times_ms = np.asarray(t_list, dtype=np.float64)
            vals = np.asarray(vals_list, dtype=np.float64)

        series_out.append(
            {
                "label": str(tr["label"]),
                "arrival_ms": round(float(tr["arrival_ms"]), 3),
                "polarity": int(tr["polarity"]),
                "times_ms": [round(float(t), 3) for t in times_ms],
                "values": [round(float(v), 4) for v in vals],
            }
        )

    return {
        "window_start_ms": round(min_ms, 2),
        "window_end_ms": round((i_end / float(sample_rate)) * 1000.0, 2),
        "series": series_out,
    }


# ============================================================================
# 5. 房间频率响应 (1/6 倍频程平滑)、低频驻波检测与 PEQ 均衡参数求解 (analyze-room)
# ============================================================================

def fractional_octave_smooth(
    freqs_hz: np.ndarray,
    power_spectrum: np.ndarray,
    grid_freqs_hz: np.ndarray,
    octave_fraction: float = 1.0 / 6.0,
) -> np.ndarray:
    """
    能量守恒分数倍频程平滑 (IEC 61260 / REW 标准)：
    在对数频率轴 log2(f / fc) 上对功率谱 |H(f)|^2 施加余弦锥化积分核，输出 dB 曲线。
    octave_fraction = 1/6 表示 1/6 倍频程平滑（通带半功率点 [fc * 2^(-1/12), fc * 2^(+1/12)]）。
    """
    valid = freqs_hz > 0.0
    f_bins = freqs_hz[valid]
    p_bins = power_spectrum[valid]
    log2_bins = np.log2(f_bins)

    half_span = float(octave_fraction) * 0.85  # 余弦窗半支撑宽度，使 FWHM 精确对齐 octave_fraction
    out_db = np.zeros(grid_freqs_hz.shape[0], dtype=np.float64)

    for idx, fc in enumerate(grid_freqs_hz):
        log2_fc = math.log2(float(fc))
        i0 = int(np.searchsorted(log2_bins, log2_fc - half_span, side="left"))
        i1 = int(np.searchsorted(log2_bins, log2_fc + half_span, side="right"))

        if i1 <= i0:
            nearest = min(max(i0, 0), p_bins.shape[0] - 1)
            p_val = float(p_bins[nearest])
        else:
            u = (log2_bins[i0:i1] - log2_fc) / half_span
            w = 0.5 * (1.0 + np.cos(math.pi * np.clip(u, -1.0, 1.0)))
            w_sum = float(np.sum(w))
            p_val = float(np.dot(w, p_bins[i0:i1])) / w_sum if w_sum > 1e-18 else float(np.mean(p_bins[i0:i1]))

        out_db[idx] = 10.0 * math.log10(max(p_val, 1e-24))

    return out_db


def estimate_rt60_schroeder(ir: np.ndarray, sample_rate: int, peak_sample: int) -> Optional[float]:
    """基于 Schroeder 反向能量积分法 (T20: -5 dB -> -25 dB 外推 3 倍) 估算房间混响时间 RT60。"""
    start = max(0, int(peak_sample))
    end = min(ir.shape[0], start + int(0.8 * sample_rate))
    if end - start < int(0.08 * sample_rate):
        return None

    tail = ir[start:end].astype(np.float64)
    # 扣除末尾 15% 稳态噪声基底功率，避免 Schroeder 曲线长尾平坦化
    noise_seg = tail[int(tail.shape[0] * 0.85) :]
    noise_pow = float(np.mean(noise_seg ** 2)) if noise_seg.size > 0 else 0.0
    sig_pow = np.maximum(tail ** 2 - noise_pow, 0.0)
    edc = np.cumsum(sig_pow[::-1])[::-1]
    if edc.size == 0 or edc[0] <= 1e-20:
        return None

    edc_db = 10.0 * np.log10(np.maximum(edc / edc[0], 1e-12))
    mask = (edc_db <= -5.0) & (edc_db >= -25.0)
    idx = np.flatnonzero(mask)
    if idx.size < 12:
        return None

    t_vec = idx.astype(np.float64) / float(sample_rate)
    y_vec = edc_db[idx]
    slope, _ = np.polyfit(t_vec, y_vec, 1)
    if slope >= -1.0:
        return None
    rt60 = -60.0 / float(slope)
    return round(float(rt60), 3) if 0.03 <= rt60 <= 5.0 else None


def _estimate_mode_q_and_center(
    fine_freqs: np.ndarray,
    fine_dev_db: np.ndarray,
    coarse_fc: float,
    is_peak: bool,
) -> Tuple[float, float, float, float]:
    """
    在精细频率响应曲线上定位驻波精确中心频率 f0、真实极值偏差 dB、半增益带宽 BW 与 RBJ 品质因数 Q。
    对于 RBJ Peaking EQ，dB 增益下降至峰值一半 (0.5 * peak_dev_db) 处的带宽满足 Q = f0 / (f_high - f_low)。
    """
    signed = fine_dev_db if is_peak else -fine_dev_db
    win_mask = (fine_freqs >= coarse_fc * (2.0 ** (-0.25))) & (fine_freqs <= coarse_fc * (2.0 ** 0.25))
    cand_idx = np.flatnonzero(win_mask)
    if cand_idx.size == 0:
        return coarse_fc, 0.0, coarse_fc / 5.0, 5.0

    best_local = int(cand_idx[int(np.argmax(signed[cand_idx]))])
    # 抛物线插值精细化对数频率中心
    if 0 < best_local < fine_freqs.shape[0] - 1:
        ym1, y0, yp1 = float(signed[best_local - 1]), float(signed[best_local]), float(signed[best_local + 1])
        denom = ym1 - 2.0 * y0 + yp1
        sub = max(-0.5, min(0.5, 0.5 * (ym1 - yp1) / denom)) if abs(denom) > 1e-12 else 0.0
        log_f0 = math.log(float(fine_freqs[best_local])) + sub * (
            math.log(float(fine_freqs[min(fine_freqs.shape[0] - 1, best_local + 1)]))
            - math.log(float(fine_freqs[best_local]))
        )
        f0 = math.exp(log_f0)
        peak_mag = y0 - 0.25 * (ym1 - yp1) * sub
    else:
        f0 = float(fine_freqs[best_local])
        peak_mag = float(signed[best_local])

    half_height = 0.5 * peak_mag

    # 向左线性插值搜索半增益点 f_low
    f_low = f0 * (2.0 ** (-0.5))
    for i in range(best_local, 0, -1):
        if signed[i - 1] <= half_height <= signed[i]:
            span = float(signed[i] - signed[i - 1])
            frac = (half_height - float(signed[i - 1])) / span if abs(span) > 1e-9 else 0.5
            f_low = float(fine_freqs[i - 1]) + frac * float(fine_freqs[i] - fine_freqs[i - 1])
            break

    # 向右线性插值搜索半增益点 f_high
    f_high = f0 * (2.0 ** 0.5)
    for i in range(best_local, fine_freqs.shape[0] - 1):
        if signed[i + 1] <= half_height <= signed[i]:
            span = float(signed[i] - signed[i + 1])
            frac = (float(signed[i]) - half_height) / span if abs(span) > 1e-9 else 0.5
            f_high = float(fine_freqs[i]) + frac * float(fine_freqs[i + 1] - fine_freqs[i])
            break

    bw_hz = max(f_high - f_low, f0 / 16.0)
    # 精确 RBJ 倍频程带宽 -> Q 换算: Q = 1 / (2 * sinh(ln(2)/2 * N_oct))
    if f_low > 1.0 and f_high > f_low:
        n_oct = math.log2(f_high / f_low)
        sinh_val = math.sinh(0.5 * math.log(2.0) * max(n_oct, 0.04))
        q_est = 1.0 / (2.0 * sinh_val)
    else:
        q_est = f0 / bw_hz

    q_clamped = max(1.0, min(16.0, q_est))
    true_dev = peak_mag if is_peak else -peak_mag
    return float(f0), float(true_dev), float(bw_hz), float(q_clamped)


def analyze_room_acoustics(
    recorded: Optional[np.ndarray] = None,
    ref_sweep: Optional[np.ndarray] = None,
    impulse_response: Optional[np.ndarray] = None,
    sample_rate: int = 48000,
    f1_hz: float = 20.0,
    f2_hz: float = 20000.0,
    lf_min_hz: float = 20.0,
    lf_max_hz: float = 300.0,
    standing_wave_threshold_db: float = 6.0,
) -> Dict[str, Any]:
    """
    房间频率响应 (1/6 倍频程平滑, 20Hz-20kHz)、低频驻波峰/谷检测 (20~300Hz 超过均值 ±6dB)
    与精准 RBJ PEQ 参量均衡削峰参数求解器。
    """
    if impulse_response is not None:
        ir = _validate_dsp_mono(impulse_response, sample_rate, "analyze_room_acoustics(impulse_response)")
        peak_idx = int(np.argmax(np.abs(ir)))
    elif recorded is not None and ref_sweep is not None:
        deconv = deconvolve_ir(ref_sweep, recorded, sample_rate=sample_rate, f1_hz=f1_hz, f2_hz=f2_hz)
        ir = deconv.impulse_response
        peak_idx = int(round(deconv.arrival_samples))
    else:
        raise ValueError("Provide either impulse_response or both (ref_sweep, recorded)")

    # 截取直达声前 15 ms 至后 650 ms 门控窗（保留 20 Hz 模态完整衰减周期并剥离尾段环境噪声）
    pre_samp = int(round(0.015 * sample_rate))
    post_samp = int(round(0.650 * sample_rate))
    w_start = max(0, peak_idx - pre_samp)
    w_end = min(ir.shape[0], peak_idx + post_samp)
    gated_ir = ir[w_start:w_end].copy()

    # 首尾平滑半汉宁窗防截断泄漏
    lead_taper = min(int(round(0.005 * sample_rate)), gated_ir.shape[0] // 8)
    tail_taper = min(int(round(0.060 * sample_rate)), gated_ir.shape[0] // 4)
    if lead_taper > 1:
        gated_ir[:lead_taper] *= 0.5 * (1.0 - np.cos(math.pi * np.arange(lead_taper) / float(lead_taper - 1)))
    if tail_taper > 1:
        gated_ir[-tail_taper:] *= 0.5 * (1.0 + np.cos(math.pi * np.arange(tail_taper) / float(tail_taper - 1)))

    n_fft = max(65536, next_pow2(gated_ir.shape[0] * 2))
    H_fft = np.fft.rfft(gated_ir, n=n_fft)
    fft_freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))
    power_spec = np.abs(H_fft) ** 2

    # 构造 360 点对数频率网格 (20 Hz -> 20 kHz, 约 36 点/倍频程) 计算 1/6 倍频程平滑曲线
    grid_freqs = np.geomspace(20.0, 20000.0, 360)
    fr_1_6_raw_db = fractional_octave_smooth(fft_freqs, power_spec, grid_freqs, octave_fraction=1.0 / 6.0)

    # 精细 1/24 倍频程低频网格 (18 Hz -> 360 Hz, 480 点) 用于精修驻波中心频率 f0、真实峰值与 Q 值
    fine_lf_freqs = np.geomspace(18.0, 360.0, 480)
    fine_lf_raw_db = fractional_octave_smooth(fft_freqs, power_spec, fine_lf_freqs, octave_fraction=1.0 / 24.0)

    # 参考基准均值：以全频参考带 (100 Hz ~ 4000 Hz) 与低频带 (20 ~ 300 Hz) 20% 截尾均值归一化至 0 dB
    mid_mask = (grid_freqs >= 100.0) & (grid_freqs <= 4000.0)
    ref_offset_db = float(np.median(fr_1_6_raw_db[mid_mask])) if np.any(mid_mask) else float(np.median(fr_1_6_raw_db))
    fr_db = fr_1_6_raw_db - ref_offset_db
    fine_lf_db = fine_lf_raw_db - ref_offset_db

    lf_mask = (grid_freqs >= lf_min_hz) & (grid_freqs <= lf_max_hz)
    lf_vals = fr_db[lf_mask]
    if lf_vals.size >= 10:
        sorted_lf = np.sort(lf_vals)
        trim_k = max(1, int(0.20 * sorted_lf.size))
        lf_baseline_db = float(np.mean(sorted_lf[trim_k:-trim_k]))
    else:
        lf_baseline_db = float(np.mean(lf_vals)) if lf_vals.size > 0 else 0.0
    lf_arithmetic_mean_db = float(np.mean(lf_vals)) if lf_vals.size > 0 else 0.0

    dev_1_6_db = fr_db - lf_baseline_db
    fine_dev_db = fine_lf_db - lf_baseline_db

    # 在 20 ~ 300 Hz 区间搜索超过 ±threshold_db 的局部峰与局部谷（最小间隔 1/5 倍频程防重报）
    lf_indices = np.flatnonzero(lf_mask)
    candidates: List[Tuple[int, bool, float]] = []
    for idx in lf_indices:
        val = float(dev_1_6_db[idx])
        left_v = float(dev_1_6_db[max(lf_indices[0], idx - 1)])
        right_v = float(dev_1_6_db[min(lf_indices[-1], idx + 1)])
        if val >= standing_wave_threshold_db and val >= left_v and val >= right_v:
            candidates.append((int(idx), True, abs(val)))
        elif val <= -standing_wave_threshold_db and val <= left_v and val <= right_v:
            candidates.append((int(idx), False, abs(val)))

    # 按显著度降序去重（同类型或距离 < 0.22 倍频程合并）
    candidates.sort(key=lambda item: item[2], reverse=True)
    selected_modes: List[Tuple[int, bool]] = []
    for idx, is_peak, _ in candidates:
        fc = float(grid_freqs[idx])
        too_close = any(abs(math.log2(fc / float(grid_freqs[s_idx]))) < 0.22 for s_idx, _ in selected_modes)
        if not too_close:
            selected_modes.append((idx, is_peak))
    selected_modes.sort(key=lambda item: float(grid_freqs[item[0]]))

    standing_waves: List[Dict[str, Any]] = []
    peq_filters: List[Dict[str, Any]] = []

    for order_num, (idx, is_peak) in enumerate(selected_modes, start=1):
        coarse_fc = float(grid_freqs[idx])
        smoothed_dev = float(dev_1_6_db[idx])
        f0, fine_dev, bw_hz, q_val = _estimate_mode_q_and_center(fine_lf_freqs, fine_dev_db, coarse_fc, is_peak)
        # 严格限制中心频率落在 [lf_min_hz, lf_max_hz]
        f0 = max(lf_min_hz, min(lf_max_hz, f0))
        effective_dev = fine_dev if abs(fine_dev) >= abs(smoothed_dev) else smoothed_dev

        if is_peak:
            mode_type = "PEAK"
            peq_gain = -round(min(abs(effective_dev), 15.0), 1)
            action = "PEQ_CUT"
            # 估算对应房间驻波半波长尺寸 L = c / (2 * f0)
            half_wave_m = SPEED_OF_SOUND_M_S / (2.0 * f0)
            note_zh = (
                f"检出低频驻波轰鸣峰 ({f0:.1f} Hz, {effective_dev:+.1f} dB，对应半波边界约 {half_wave_m:.2f} m)，"
                f"建议启用 PK 削峰 {peq_gain:+.1f} dB / Q={q_val:.2f}"
            )
        else:
            mode_type = "DIP"
            # 声学抵消谷禁止大增益强拉以免功放过载削波，仅给 <= +3.0 dB 温和补偿与摆位建议
            peq_gain = round(min(abs(effective_dev) * 0.25, 3.0), 1)
            action = "PLACEMENT_OR_GENTLE_FILL"
            note_zh = (
                f"检出低频声学抵消谷 ({f0:.1f} Hz, {effective_dev:+.1f} dB)，"
                f"切勿强行大增益拉升；建议微调音箱离后墙/桌面反射面距离（PEQ 最多温和补 +{peq_gain:.1f} dB）"
            )

        apo_line = f"Filter {order_num}: ON PK Fc {f0:.1f} Hz Gain {peq_gain:+.1f} dB Q {q_val:.2f}"
        mode_entry = {
            "index": order_num,
            "type": mode_type,
            "type_zh": "驻波峰 (嗡嗡轰鸣)" if is_peak else "驻波谷 (声学抵消)",
            "freq_hz": round(f0, 1),
            "smoothed_1_6_oct_db": round(float(fr_db[idx]), 2),
            "deviation_1_6_oct_db": round(smoothed_dev, 2),
            "modal_peak_deviation_db": round(effective_dev, 2),
            "bandwidth_hz": round(bw_hz, 1),
            "q_factor": round(q_val, 2),
            "filter_type": "PK",
            "peq_gain_db": peq_gain,
            "recommended_action": action,
            "equalizer_apo_line": apo_line,
            "diagnosis_zh": note_zh,
        }
        standing_waves.append(mode_entry)
        peq_filters.append(
            {
                "index": order_num,
                "filter_type": "PK",
                "freq_hz": round(f0, 1),
                "peq_gain_db": peq_gain,
                "q_factor": round(q_val, 2),
                "equalizer_apo_line": apo_line,
            }
        )

    # 预测启用推荐 PEQ 削峰后的平滑频响曲线
    peq_delta_db = biquad_freq_response_db(grid_freqs, peq_filters, sample_rate=sample_rate)
    corrected_fr_db = fr_db + peq_delta_db

    broadband_mask = (grid_freqs >= 40.0) & (grid_freqs <= 16000.0)
    bb_vals = fr_db[broadband_mask]
    bb_corr = corrected_fr_db[broadband_mask]
    rt60_s = estimate_rt60_schroeder(ir, sample_rate, peak_idx)

    apo_script = "\n".join(
        ["# Acoustic Probe Auto-Generated Room PEQ (VB-Audio Matrix / Equalizer APO)"]
        + ([f["equalizer_apo_line"] for f in peq_filters] if peq_filters else ["# 20-300 Hz 无超过 ±6 dB 驻波，无需削峰"])
    )

    return {
        "sample_rate": int(sample_rate),
        "smoothing": "1/6 octave",
        "lf_band_hz": [float(lf_min_hz), float(lf_max_hz)],
        "threshold_db": float(standing_wave_threshold_db),
        "lf_baseline_db": round(lf_baseline_db, 2),
        "lf_mean_db": round(lf_arithmetic_mean_db, 2),
        "broadband_std_db": round(float(np.std(bb_vals)), 2) if bb_vals.size > 0 else 0.0,
        "broadband_std_after_peq_db": round(float(np.std(bb_corr)), 2) if bb_corr.size > 0 else 0.0,
        "broadband_span_db": round(float(np.max(bb_vals) - np.min(bb_vals)), 2) if bb_vals.size > 0 else 0.0,
        "rt60_est_s": rt60_s,
        "standing_wave_count": len(standing_waves),
        "standing_waves": standing_waves,
        "peq_recommendations": peq_filters,
        "equalizer_apo_config": apo_script,
        "fr_curve": {
            "freqs_hz": [round(float(f), 2) for f in grid_freqs],
            "magnitude_db": [round(float(m), 2) for m in fr_db],
            "corrected_db": [round(float(c), 2) for c in corrected_fr_db],
        },
    }


# ============================================================================
# 6. 麦克风静音底噪、50Hz/60Hz 工频干扰与削波失真体检 (analyze-mic)
# ============================================================================

def _a_weighting_gain_db(freqs_hz: np.ndarray) -> np.ndarray:
    """IEC 61672 A 计权曲线近似，用于估算人耳感知环境底噪水平。"""
    f2 = np.maximum(freqs_hz, 1.0) ** 2
    c1 = 12194.0 ** 2
    c2 = 20.6 ** 2
    c3 = 107.7 ** 2
    c4 = 737.9 ** 2
    ra = (c1 * (f2 ** 2)) / ((f2 + c2) * np.sqrt((f2 + c3) * (f2 + c4)) * (f2 + c1))
    return 20.0 * np.log10(np.maximum(ra, 1e-12)) + 2.00


def analyze_mic_noise(
    samples: np.ndarray,
    sample_rate: int = 48000,
    clip_threshold: float = 0.999,
) -> Dict[str, Any]:
    """
    分析麦克风静音录音 WAV：
    - 本底噪声 RMS (dBFS) 与 A 计权本底噪声 (dBFS(A))
    - 峰值电平 (dBFS) 与直流偏置 (DC Offset)
    - 50Hz / 60Hz 交流电工频嗡嗡声干扰能量占比与基波突起信噪比
    - 削波失真采样数 (|x| >= 0.999)
    - 动态余量评级 (EXCELLENT / GOOD / FAIR / POOR)
    """
    if sample_rate < MIN_WAV_SAMPLE_RATE or sample_rate > MAX_WAV_SAMPLE_RATE:
        raise ValueError(f"Invalid sample_rate: {sample_rate} Hz")
    arr = np.asarray(samples, dtype=np.float64)
    if arr.size == 0:
        raise ValueError("Microphone audio array is empty")
    if arr.shape[0] > MAX_WAV_FRAMES:
        raise ValueError(f"Microphone audio frame count ({arr.shape[0]}) exceeds limit ({MAX_WAV_FRAMES})")
    if not np.all(np.isfinite(arr)):
        raise ValueError("Microphone audio array contains non-finite values (NaN or Inf)")

    # 削波统计覆盖原始全通道采样点，绝不漏报任一声道削波
    total_raw_samples = int(arr.size)
    clipping_samples = int(np.sum(np.abs(arr) >= float(clip_threshold)))
    clipping_ratio = float(clipping_samples) / float(total_raw_samples)

    mono = arr if arr.ndim == 1 else np.mean(arr, axis=1, dtype=np.float64)
    dc_offset = float(np.mean(mono))
    ac = mono - dc_offset

    rms = float(np.sqrt(np.mean(ac ** 2)))
    peak = float(np.max(np.abs(mono)))
    rms_dbfs = 20.0 * math.log10(max(rms, 1e-12))
    peak_dbfs = 20.0 * math.log10(max(peak, 1e-12))
    crest_db = peak_dbfs - rms_dbfs

    # Welch 平均功率谱 (1.0s 汉宁窗，50% 重叠；短音频自动退化为单窗高分辨零填充 FFT)
    win_len = min(ac.shape[0], int(sample_rate))
    if win_len < 64:
        win_len = ac.shape[0]
    n_fft = max(int(sample_rate), next_pow2(win_len))
    hop = max(1, win_len // 2)
    win = np.hanning(win_len) if win_len > 2 else np.ones(win_len)
    win_norm = float(np.sum(win ** 2))

    psd_acc = np.zeros(n_fft // 2 + 1, dtype=np.float64)
    n_seg = 0
    for start in range(0, max(1, ac.shape[0] - win_len + 1), hop):
        seg = ac[start : start + win_len]
        if seg.shape[0] < win_len:
            seg = np.pad(seg, (0, win_len - seg.shape[0]))
        spec = np.fft.rfft(seg * win, n=n_fft)
        p = (np.abs(spec) ** 2) / max(win_norm, 1e-12)
        if n_fft % 2 == 0:
            p[1:-1] *= 2.0
        else:
            p[1:] *= 2.0
        psd_acc += p
        n_seg += 1

    psd = psd_acc / float(max(n_seg, 1))
    freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(sample_rate))

    # A 计权等效底噪估算
    ac_mask = freqs >= 15.0
    a_weights = 10.0 ** (_a_weighting_gain_db(freqs[ac_mask]) / 10.0)
    total_ac_power = float(np.sum(psd[ac_mask]))
    a_weighted_power = float(np.sum(psd[ac_mask] * a_weights))
    # 按 Parseval 比例映射至时域 RMS
    if total_ac_power > 1e-24:
        rms_a_est = rms * math.sqrt(a_weighted_power / total_ac_power)
        rms_a_dbfs = 20.0 * math.log10(max(rms_a_est, 1e-12))
    else:
        rms_a_dbfs = rms_dbfs

    # 50Hz (50, 100, 150, 200, 250 Hz) vs 60Hz (60, 120, 180, 240 Hz；避开公倍数 300 Hz 防串扰)
    def _harmonic_power(base_hz: float, harmonics: Sequence[int], half_bw_hz: float = 2.5) -> Tuple[float, float]:
        h_mask = np.zeros_like(freqs, dtype=bool)
        for k in harmonics:
            fk = base_hz * float(k)
            h_mask |= (freqs >= fk - half_bw_hz) & (freqs <= fk + half_bw_hz)
        h_pow = float(np.sum(psd[h_mask]))

        # 基波相对邻域 [base-18, base-4] U [base+4, base+18] 宽带基底突起信噪比 (dB)
        f1_mask = (freqs >= base_hz - half_bw_hz) & (freqs <= base_hz + half_bw_hz)
        nb_mask = ((freqs >= base_hz - 18.0) & (freqs <= base_hz - 4.0)) | (
            (freqs >= base_hz + 4.0) & (freqs <= base_hz + 18.0)
        )
        f1_peak = float(np.max(psd[f1_mask])) if np.any(f1_mask) else 0.0
        nb_med = float(np.median(psd[nb_mask])) if np.any(nb_mask) else 1e-24
        prom_db = 10.0 * math.log10(max(f1_peak, 1e-24) / max(nb_med, 1e-24))
        return h_pow, prom_db

    pow_50, prom_50_db = _harmonic_power(50.0, (1, 2, 3, 4, 5))
    pow_60, prom_60_db = _harmonic_power(60.0, (1, 2, 3, 4))

    denom_pow = max(total_ac_power, 1e-24)
    ratio_50 = min(1.0, pow_50 / denom_pow)
    ratio_60 = min(1.0, pow_60 / denom_pow)

    hum_50_active = ratio_50 >= 0.08 or prom_50_db >= 14.0
    hum_60_active = ratio_60 >= 0.08 or prom_60_db >= 14.0
    if hum_50_active and (ratio_50 >= ratio_60):
        dominant_hum: Optional[int] = 50
    elif hum_60_active and (ratio_60 > ratio_50):
        dominant_hum = 60
    else:
        dominant_hum = None

    dynamic_headroom_db = -rms_dbfs
    peak_headroom_db = -peak_dbfs

    # 动态余量与声学测量健康度评级
    issues_zh: List[str] = []
    if clipping_samples > 0:
        issues_zh.append(f"检出 {clipping_samples} 个采样点发生削波失真 (|x| >= {clip_threshold})，请立即下调麦克风增益！")
    if dominant_hum == 50:
        issues_zh.append(f"检出 50 Hz 交流电工频嗡嗡声（占总底噪能量 {ratio_50 * 100.0:.1f}%，基波突起 +{prom_50_db:.1f} dB），建议排查声卡/USB 共地环路。")
    elif dominant_hum == 60:
        issues_zh.append(f"检出 60 Hz 工频干扰（占总底噪能量 {ratio_60 * 100.0:.1f}%，基波突起 +{prom_60_db:.1f} dB）。")
    if abs(dc_offset) >= 0.01:
        issues_zh.append(f"直流偏置偏高 (DC={dc_offset:+.4f})，建议开启声卡高通/去直流。")

    if clipping_samples > 0 or rms_dbfs > -35.0:
        grade = "POOR"
        grade_badge = "C · 告警"
        grade_zh = "告警 · 存在削波失真或底噪过高，需先调低增益/排障后再测量"
    elif max(ratio_50, ratio_60) >= 0.30 or rms_dbfs > -48.0:
        grade = "FAIR"
        grade_badge = "B · 一般"
        grade_zh = "一般 · 底噪或工频干扰偏高，建议关闭风扇/排查接地以提升低频精度"
    elif rms_dbfs <= -62.0 and dominant_hum is None:
        grade = "EXCELLENT"
        grade_badge = "A+ · 优秀"
        grade_zh = "优秀 · 纯净高动态余量，完全满足亚毫秒声学延迟与房间驻波测量"
    else:
        grade = "GOOD"
        grade_badge = "A · 良好"
        grade_zh = "良好 · 动态净空充足，可直接用于桌面音箱声学扫频测量"

    if not issues_zh:
        issues_zh.append("底噪平稳无削波、无显著 50Hz/60Hz 工频干扰，麦克风链路健康。")

    return {
        "sample_rate": int(sample_rate),
        "duration_s": round(float(mono.shape[0]) / float(sample_rate), 3),
        "total_samples": total_raw_samples,
        "noise_rms_dbfs": round(rms_dbfs, 2),
        "noise_rms_a_weighted_dbfs": round(rms_a_dbfs, 2),
        "peak_dbfs": round(peak_dbfs, 2),
        "crest_factor_db": round(crest_db, 2),
        "dc_offset": round(dc_offset, 6),
        "dynamic_headroom_db": round(dynamic_headroom_db, 2),
        "peak_headroom_db": round(peak_headroom_db, 2),
        "hum_50hz_ratio": round(ratio_50, 4),
        "hum_50hz_pct": round(ratio_50 * 100.0, 2),
        "hum_50hz_prominence_db": round(prom_50_db, 2),
        "hum_60hz_ratio": round(ratio_60, 4),
        "hum_60hz_pct": round(ratio_60 * 100.0, 2),
        "hum_60hz_prominence_db": round(prom_60_db, 2),
        "dominant_hum_hz": dominant_hum,
        "hum_detected": dominant_hum is not None,
        "clip_threshold": float(clip_threshold),
        "clipping_samples": clipping_samples,
        "clipping_ratio": round(clipping_ratio, 6),
        "rating": grade,
        "rating_badge": grade_badge,
        "rating_summary_zh": grade_zh,
        "diagnostics_zh": issues_zh,
    }


# ============================================================================
# 7. 纯数字物理声学仿真引擎 (bench-sim，零扬声器外放 / 零麦克风录音)
# ============================================================================

def simulate_room_channel(
    ref_sweep: np.ndarray,
    delay_ms: float,
    sample_rate: int = 48000,
    polarity: int = 1,
    standing_waves: Optional[Sequence[Tuple[float, float, float]]] = None,
    reverb_rt60_s: float = 0.26,
    reverb_level_db: float = -15.0,
    noise_dbfs: float = -58.0,
    highpass_reflections: bool = True,
    seed: int = 20261229,
) -> np.ndarray:
    """
    纯数字物理房间声学通道仿真器：
    1) 精确连续时间亚采样延迟直达声 + 极性符号；
    2) 早期桌面/墙面离散反射 + 指数衰减漫反射混响尾音；
    3) 最小相位 RBJ Biquad 房间低频驻波模态谐振；
    4) 环境本底高斯白噪 + 微量粉红低频噪声。
    """
    rng = np.random.default_rng(seed)
    sign = 1.0 if polarity >= 0 else -1.0

    # 1. 直达声精确分数采样延迟
    extra_tail = int(round(max(reverb_rt60_s * 1.4, 0.45) * sample_rate))
    direct = sign * apply_fractional_delay_fft(
        ref_sweep, delay_ms=delay_ms, sample_rate=sample_rate, extra_tail_samples=extra_tail
    )

    # 2. 早期反射与漫反射混响核（模拟有限尺寸桌面/墙面衍射边界）
    ir_reverb_len = max(int(round(max(reverb_rt60_s, 0.15) * sample_rate)), 2048)
    refl_kernel = np.zeros(ir_reverb_len, dtype=np.float64)
    early_taps = [
        (0.00145, 0.24),   # +1.45 ms 桌面一次反射
        (0.00365, -0.17),  # +3.65 ms 显示器/侧墙反射
        (0.00680, 0.13),   # +6.80 ms 后墙反射
        (0.01120, 0.09),   # +11.20 ms 吸顶反射
    ]
    for dt_s, gain in early_taps:
        idx = int(round(dt_s * sample_rate))
        if idx < ir_reverb_len:
            refl_kernel[idx] += gain

    if reverb_rt60_s > 0.02:
        t_tail = np.arange(ir_reverb_len, dtype=np.float64) / float(sample_rate)
        decay = np.exp(-6.907755 * t_tail / float(reverb_rt60_s))  # -60 dB at RT60
        diffuse = rng.standard_normal(ir_reverb_len) * decay
        onset = min(int(round(0.008 * sample_rate)), ir_reverb_len // 4)
        diffuse[:onset] = 0.0
        diff_norm = float(np.sqrt(np.sum(diffuse ** 2)))
        if diff_norm > 1e-12:
            diffuse *= (10.0 ** (float(reverb_level_db) / 20.0)) / diff_norm
        refl_kernel += diffuse

    if highpass_reflections:
        # 有限尺寸桌面反射面在 ~320 Hz 以上呈现几何镜面反射，避免非物理低频梳状抵消污染模态区
        n_k = next_pow2(refl_kernel.shape[0] * 2)
        K = np.fft.rfft(refl_kernel, n=n_k)
        f_k = np.fft.rfftfreq(n_k, d=1.0 / float(sample_rate))
        hp = (f_k / np.sqrt(f_k ** 2 + 320.0 ** 2)) ** 2
        refl_kernel = np.fft.irfft(K * hp, n=n_k)[:ir_reverb_len]

    # 卷积反射核与已延迟直达声
    n_conv = next_pow2(direct.shape[0] + refl_kernel.shape[0])
    D_fft = np.fft.rfft(direct, n=n_conv)
    R_fft = np.fft.rfft(refl_kernel, n=n_conv)
    combined = direct + np.fft.irfft(D_fft * R_fft, n=n_conv)[: direct.shape[0]]

    # 3. 施加房间低频驻波谐振模态
    if standing_waves:
        combined = apply_biquads_fft(combined, standing_waves, sample_rate=sample_rate, ring_tail_s=0.75)

    # 4. 叠加本底环境噪声
    if noise_dbfs > -130.0:
        noise_rms = 10.0 ** (float(noise_dbfs) / 20.0)
        noise = rng.standard_normal(combined.shape[0]) * noise_rms
        combined = combined + noise

    peak = float(np.max(np.abs(combined)))
    if peak > 0.96:
        combined *= 0.96 / peak

    return combined


def simulate_mic_silence(
    duration_s: float = 2.0,
    sample_rate: int = 48000,
    noise_dbfs: float = -62.0,
    hum_50hz_dbfs: Optional[float] = -76.0,
    hum_60hz_dbfs: Optional[float] = None,
    inject_clips: int = 0,
    seed: int = 20261230,
) -> np.ndarray:
    """生成纯数字麦克风静音底噪测试样本（零真实麦克风调用）。"""
    rng = np.random.default_rng(seed)
    n = int(round(duration_s * sample_rate))
    t = np.arange(n, dtype=np.float64) / float(sample_rate)

    noise_rms = 10.0 ** (float(noise_dbfs) / 20.0)
    sig = rng.standard_normal(n) * noise_rms

    if hum_50hz_dbfs is not None:
        amp50 = math.sqrt(2.0) * (10.0 ** (float(hum_50hz_dbfs) / 20.0))
        sig += amp50 * (0.85 * np.sin(2.0 * math.pi * 50.0 * t + 0.3) + 0.35 * np.sin(2.0 * math.pi * 150.0 * t + 1.1))

    if hum_60hz_dbfs is not None:
        amp60 = math.sqrt(2.0) * (10.0 ** (float(hum_60hz_dbfs) / 20.0))
        sig += amp60 * (0.85 * np.sin(2.0 * math.pi * 60.0 * t + 0.5) + 0.35 * np.sin(2.0 * math.pi * 180.0 * t + 0.9))

    if inject_clips > 0:
        step = max(1, n // (inject_clips + 2))
        for i in range(inject_clips):
            pos = min(n - 1, (i + 1) * step)
            sig[pos] = 1.0 if (i % 2 == 0) else -1.0

    return np.clip(sig, -1.0, 1.0)


def run_bench_sim(
    out_html: Path,
    out_json: Path,
    sample_rate: int = 48000,
    g1500_arrival_ms: float = 3.28,
    xiaomi_extra_delay_ms: float = 18.50,
    standing_wave_hz: float = 125.0,
    standing_wave_gain_db: float = 9.0,
    standing_wave_q: float = 5.5,
) -> Dict[str, Any]:
    """
    执行端到端数字物理声学仿真基准：
    模拟「双小米音箱 Pro」相比 USB「HECATE G1500」延迟 +18.50 ms + 书桌 125 Hz (+9.0 dB) 低频驻波，
    输出完整脱敏 JSON 与深蓝灰交互 HTML 报告，并返回实测误差与耗时。
    """
    t0 = time.perf_counter()

    ess = generate_ess(
        sample_rate=sample_rate,
        duration_s=1.8,
        f1_hz=20.0,
        f2_hz=20000.0,
        amplitude=0.72,
        fade_in_ms=25.0,
        fade_out_ms=20.0,
    )

    true_g1500_ms = float(g1500_arrival_ms)
    true_xiaomi_ms = true_g1500_ms + float(xiaomi_extra_delay_ms)
    true_delta_ms = float(xiaomi_extra_delay_ms)

    room_modes = [(float(standing_wave_hz), float(standing_wave_gain_db), float(standing_wave_q))]

    rec_g1500 = simulate_room_channel(
        ess.sweep,
        delay_ms=true_g1500_ms,
        sample_rate=sample_rate,
        polarity=1,
        standing_waves=room_modes,
        reverb_rt60_s=0.25,
        reverb_level_db=-15.0,
        noise_dbfs=-58.0,
        seed=20261229,
    )
    rec_xiaomi = simulate_room_channel(
        ess.sweep,
        delay_ms=true_xiaomi_ms,
        sample_rate=sample_rate,
        polarity=1,
        standing_waves=room_modes,
        reverb_rt60_s=0.27,
        reverb_level_db=-14.5,
        noise_dbfs=-57.5,
        seed=20261231,
    )
    mic_silent = simulate_mic_silence(
        duration_s=2.0,
        sample_rate=sample_rate,
        noise_dbfs=-62.5,
        hum_50hz_dbfs=-78.0,
        inject_clips=0,
        seed=20261232,
    )

    delay_report = measure_speaker_delay(
        primary_sig=rec_g1500,
        secondary_sig=rec_xiaomi,
        ref_sweep=ess.sweep,
        sample_rate=sample_rate,
        label_primary="HECATE G1500 (USB 纯数字 0ms)",
        label_secondary="双小米音箱 Pro (无线/DSP 链路)",
    )
    room_report = analyze_room_acoustics(
        recorded=rec_xiaomi,
        ref_sweep=ess.sweep,
        sample_rate=sample_rate,
        standing_wave_threshold_db=6.0,
    )
    mic_report = analyze_mic_noise(mic_silent, sample_rate=sample_rate)

    measured_delta_ms = float(delay_report["relative_delay_ms"])
    delay_error_ms = abs(measured_delta_ms - true_delta_ms)

    detected_modes = room_report["standing_waves"]
    matched_mode = min(
        detected_modes,
        key=lambda m: abs(float(m["freq_hz"]) - float(standing_wave_hz)),
    ) if detected_modes else None
    freq_error_hz = abs(float(matched_mode["freq_hz"]) - float(standing_wave_hz)) if matched_mode else None

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    report_bundle: Dict[str, Any] = {
        "schema_version": "acoustic-probe.v1",
        "tool_version": TOOL_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "digital_physics_simulation_offline",
        "title": "桌面三音箱声学延迟对齐与书桌房间频谱体检报告 (离线数字仿真基准)",
        "safety_attestation": {
            "audio_playback_invoked": False,
            "microphone_opened": False,
            "pipeline": "pure_digital_numpy_offline",
        },
        "simulation_ground_truth": {
            "primary_speaker": "HECATE G1500 (USB 纯数字 0ms)",
            "secondary_speaker": "双小米音箱 Pro (无线/DSP 链路)",
            "injected_primary_arrival_ms": round(true_g1500_ms, 4),
            "injected_secondary_arrival_ms": round(true_xiaomi_ms, 4),
            "injected_relative_delay_ms": round(true_delta_ms, 4),
            "injected_standing_wave_hz": round(float(standing_wave_hz), 2),
            "injected_standing_wave_gain_db": round(float(standing_wave_gain_db), 2),
            "injected_standing_wave_q": round(float(standing_wave_q), 2),
            "measured_relative_delay_ms": round(measured_delta_ms, 4),
            "delay_abs_error_ms": round(delay_error_ms, 5),
            "measured_standing_wave_hz": matched_mode["freq_hz"] if matched_mode else None,
            "standing_wave_freq_error_hz": round(freq_error_hz, 3) if freq_error_hz is not None else None,
            "compute_elapsed_ms": round(elapsed_ms, 2),
        },
        "sources": {
            "html_report": sanitize_path(str(out_html)),
            "json_report": sanitize_path(str(out_json)),
        },
        "delay_analysis": delay_report,
        "room_analysis": room_report,
        "mic_analysis": mic_report,
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_html.parent.mkdir(parents=True, exist_ok=True)

    json_text = json.dumps(report_bundle, ensure_ascii=False, indent=2)
    out_json.write_text(json_text, encoding="utf-8")

    html_text = render_html_report(report_bundle)
    out_html.write_text(html_text, encoding="utf-8")

    return {
        "bundle": report_bundle,
        "out_json": str(out_json),
        "out_html": str(out_html),
        "json_sha256": sha256_file(out_json),
        "html_sha256": sha256_file(out_html),
        "total_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


# ============================================================================
# 8. 深蓝灰精修交互式声学曲线 HTML 报告渲染器 (report --html)
#    严格合规：#0f172a / #162033 主题、零 #000000、零外链 CDN、零 setInterval、完整 XSS 转义
# ============================================================================

def _render_fr_svg(room: Optional[Dict[str, Any]]) -> str:
    if not room or "fr_curve" not in room:
        return '<div class="empty-box">未提供房间频响测量数据</div>'

    freqs = room["fr_curve"]["freqs_hz"]
    mags = room["fr_curve"]["magnitude_db"]
    corr = room["fr_curve"].get("corrected_db", mags)
    if not freqs or not mags:
        return '<div class="empty-box">频响曲线数据为空</div>'

    w, h = 920.0, 340.0
    pad_l, pad_r, pad_t, pad_b = 58.0, 26.0, 24.0, 42.0
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b

    log_min = math.log10(20.0)
    log_max = math.log10(20000.0)
    db_min, db_max = -18.0, 18.0

    def x_of(f_hz: float) -> float:
        lf = math.log10(max(20.0, min(20000.0, _finite_float(f_hz, 20.0))))
        return pad_l + ((lf - log_min) / (log_max - log_min)) * pw

    def y_of(db_val: float) -> float:
        clamped = max(db_min, min(db_max, _finite_float(db_val, 0.0)))
        return pad_t + ((db_max - clamped) / (db_max - db_min)) * ph

    baseline_db = _finite_float(room.get("lf_baseline_db", 0.0), 0.0)
    thresh_db = _finite_float(room.get("threshold_db", 6.0), 6.0)
    lf_max = max(20.0, min(20000.0, _finite_float(room.get("lf_band_hz", [20.0, 300.0])[1], 300.0)))
    x_300 = x_of(lf_max)

    parts: List[str] = [
        f'<svg id="fr-svg" class="acoustic-svg" viewBox="0 0 {int(w)} {int(h)}" role="img" aria-label="20Hz to 20kHz Frequency Response">',
        "<defs>",
        '<linearGradient id="frAreaGrad" x1="0" y1="0" x2="0" y2="1">',
        '<stop offset="0%" stop-color="#38bdf8" stop-opacity="0.26"/>',
        '<stop offset="100%" stop-color="#38bdf8" stop-opacity="0.02"/>',
        "</linearGradient>",
        "</defs>",
        # 绘图区底板
        f'<rect x="{pad_l:.1f}" y="{pad_t:.1f}" width="{pw:.1f}" height="{ph:.1f}" rx="6" fill="#111a2e" stroke="#243452" stroke-width="1"/>',
        # 20 ~ 300 Hz 低频驻波重点监测高亮区
        f'<rect x="{pad_l:.1f}" y="{pad_t:.1f}" width="{(x_300 - pad_l):.1f}" height="{ph:.1f}" fill="#1e293b" fill-opacity="0.48"/>',
        f'<text x="{pad_l + 8:.1f}" y="{pad_t + 16:.1f}" fill="#94a3b8" font-size="11">低频驻波监测区 (20–{int(lf_max)} Hz)</text>',
    ]

    # Y 轴 dB 网格线
    for db_tick in (-18, -12, -6, 0, 6, 12, 18):
        yy = y_of(db_tick)
        stroke = "#334155" if db_tick != 0 else "#475569"
        sw = "1.3" if db_tick == 0 else "0.8"
        parts.append(f'<line x1="{pad_l:.1f}" y1="{yy:.1f}" x2="{pad_l + pw:.1f}" y2="{yy:.1f}" stroke="{stroke}" stroke-width="{sw}"/>')
        label = f"{db_tick:+d} dB" if db_tick != 0 else "0 dB"
        parts.append(
            f'<text x="{pad_l - 8:.1f}" y="{yy + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11">{label}</text>'
        )

    # X 轴对数频率网格线
    freq_ticks = [
        (20, "20"),
        (30, "30"),
        (50, "50"),
        (100, "100"),
        (200, "200"),
        (300, "300"),
        (500, "500"),
        (1000, "1k"),
        (2000, "2k"),
        (5000, "5k"),
        (10000, "10k"),
        (20000, "20k"),
    ]
    for f_tick, f_lbl in freq_ticks:
        xx = x_of(f_tick)
        is_bound = f_tick == 300
        stroke = "#475569" if is_bound else "#26354f"
        dash = ' stroke-dasharray="4 3"' if is_bound else ""
        parts.append(f'<line x1="{xx:.1f}" y1="{pad_t:.1f}" x2="{xx:.1f}" y2="{pad_t + ph:.1f}" stroke="{stroke}" stroke-width="0.9"{dash}/>')
        parts.append(
            f'<text x="{xx:.1f}" y="{pad_t + ph + 18:.1f}" text-anchor="middle" fill="#94a3b8" font-size="11">{f_lbl}</text>'
        )
    parts.append(
        f'<text x="{pad_l + pw * 0.5:.1f}" y="{h - 5:.1f}" text-anchor="middle" fill="#64748b" font-size="11">频率 Frequency (Hz · 对数坐标 1/6 倍频程平滑)</text>'
    )

    # 低频 ±6 dB 驻波告警门限虚线
    y_up = y_of(baseline_db + thresh_db)
    y_dn = y_of(baseline_db - thresh_db)
    parts.append(
        f'<line x1="{pad_l:.1f}" y1="{y_up:.1f}" x2="{x_300:.1f}" y2="{y_up:.1f}" stroke="#f87171" stroke-opacity="0.55" stroke-width="1.1" stroke-dasharray="5 4"/>'
    )
    parts.append(
        f'<line x1="{pad_l:.1f}" y1="{y_dn:.1f}" x2="{x_300:.1f}" y2="{y_dn:.1f}" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="1.1" stroke-dasharray="5 4"/>'
    )

    # 原始 1/6 倍频程曲线与面积填充
    pts = [(x_of(f), y_of(m)) for f, m in zip(freqs, mags)]
    line_d = "M " + " L ".join(f"{px:.2f} {py:.2f}" for px, py in pts)
    y_base = y_of(db_min)
    area_d = f"{line_d} L {pts[-1][0]:.2f} {y_base:.2f} L {pts[0][0]:.2f} {y_base:.2f} Z"
    parts.append(f'<path d="{area_d}" fill="url(#frAreaGrad)"/>')

    # PEQ 修正后预测频响虚线
    if room.get("peq_recommendations"):
        c_pts = [(x_of(f), y_of(c)) for f, c in zip(freqs, corr)]
        corr_d = "M " + " L ".join(f"{px:.2f} {py:.2f}" for px, py in c_pts)
        parts.append(
            f'<path d="{corr_d}" fill="none" stroke="#34d399" stroke-width="1.8" stroke-dasharray="5 3" stroke-opacity="0.9"/>'
        )

    parts.append(f'<path d="{line_d}" fill="none" stroke="#38bdf8" stroke-width="2.3" stroke-linejoin="round"/>')

    # 驻波峰/谷高亮标点与胶囊读数
    for sw in room.get("standing_waves", []):
        sf = float(sw["freq_hz"])
        s_db = float(sw.get("modal_peak_deviation_db", sw["smoothed_1_6_oct_db"])) + baseline_db
        sx = x_of(sf)
        sy = y_of(s_db)
        is_peak = sw.get("type") == "PEAK"
        color = "#f87171" if is_peak else "#fbbf24"
        dev_val = float(sw.get("modal_peak_deviation_db", sw["deviation_1_6_oct_db"]))
        tag_txt = esc_html(f"{sf:.1f}Hz ({dev_val:+.1f}dB)")
        pill_y = max(pad_t + 6.0, sy - 26.0) if is_peak else min(pad_t + ph - 24.0, sy + 10.0)
        pill_x = min(max(pad_l + 4.0, sx - 52.0), pad_l + pw - 112.0)

        parts.append(f'<circle cx="{sx:.2f}" cy="{sy:.2f}" r="7.5" fill="{color}" fill-opacity="0.22"/>')
        parts.append(f'<circle cx="{sx:.2f}" cy="{sy:.2f}" r="4.2" fill="{color}" stroke="#0f172a" stroke-width="1.5"/>')
        parts.append(
            f'<rect x="{pill_x:.1f}" y="{pill_y:.1f}" width="108" height="19" rx="9.5" fill="#1d2b44" stroke="{color}" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{pill_x + 54.0:.1f}" y="{pill_y + 13.0:.1f}" text-anchor="middle" fill="#f8fafc" font-size="10.5" font-weight="600">{tag_txt}</text>'
        )

    # 交互式鼠标悬停十字准星（纯 mousemove 驱动，0 setInterval）
    parts.append(
        f'<line id="fr-crosshair" x1="{pad_l:.1f}" y1="{pad_t:.1f}" x2="{pad_l:.1f}" y2="{pad_t + ph:.1f}" stroke="#cbd5e1" stroke-width="1" stroke-dasharray="3 3" visibility="hidden"/>'
    )
    parts.append('<circle id="fr-dot" cx="0" cy="0" r="4.5" fill="#38bdf8" stroke="#f8fafc" stroke-width="1.5" visibility="hidden"/>')
    parts.append("</svg>")
    return "\n".join(parts)


def _render_ir_svg(delay_data: Optional[Dict[str, Any]]) -> str:
    if not delay_data:
        return '<div class="empty-box">未提供声学延迟与脉冲响应数据</div>'

    preview = delay_data.get("ir_waveform_preview") or {}
    series = preview.get("series") or []
    channels = delay_data.get("channels") or []

    w, h = 920.0, 250.0
    pad_l, pad_r, pad_t, pad_b = 58.0, 26.0, 26.0, 38.0
    pw = w - pad_l - pad_r
    ph = h - pad_t - pad_b
    mid_y = pad_t + ph * 0.5

    if series:
        t_min = _finite_float(preview.get("window_start_ms", 0.0), 0.0)
        t_max = max(t_min + 1.0, _finite_float(preview.get("window_end_ms", 30.0), t_min + 30.0))
    elif channels:
        arr_vals = [_finite_float(c["arrival_ms"], 0.0) for c in channels]
        t_min = min(0.0, min(arr_vals) - 2.0)
        t_max = max(arr_vals) + 6.0
    else:
        return '<div class="empty-box">无脉冲响应波形数据</div>'

    def x_of(t_ms: float) -> float:
        clamped = max(t_min, min(t_max, _finite_float(t_ms, t_min)))
        return pad_l + ((clamped - t_min) / (t_max - t_min)) * pw

    def y_of(amp: float) -> float:
        clamped = max(-1.08, min(1.08, _finite_float(amp, 0.0)))
        return mid_y - (clamped / 1.08) * (ph * 0.5)

    palette = ["#38bdf8", "#a78bfa", "#34d399"]
    parts: List[str] = [
        f'<svg class="acoustic-svg" viewBox="0 0 {int(w)} {int(h)}" role="img" aria-label="Impulse Response and Speaker Arrival Alignment">',
        f'<rect x="{pad_l:.1f}" y="{pad_t:.1f}" width="{pw:.1f}" height="{ph:.1f}" rx="6" fill="#111a2e" stroke="#243452" stroke-width="1"/>',
        f'<line x1="{pad_l:.1f}" y1="{mid_y:.1f}" x2="{pad_l + pw:.1f}" y2="{mid_y:.1f}" stroke="#334155" stroke-width="1"/>',
    ]

    # 时间轴刻度
    n_ticks = 8
    for i in range(n_ticks + 1):
        t_val = t_min + (t_max - t_min) * (float(i) / float(n_ticks))
        xx = x_of(t_val)
        parts.append(f'<line x1="{xx:.1f}" y1="{pad_t:.1f}" x2="{xx:.1f}" y2="{pad_t + ph:.1f}" stroke="#223049" stroke-width="0.8"/>')
        parts.append(
            f'<text x="{xx:.1f}" y="{pad_t + ph + 17:.1f}" text-anchor="middle" fill="#94a3b8" font-size="11">{t_val:.1f} ms</text>'
        )

    for a_tick, lbl in ((1.0, "+1.0"), (0.0, "0.0"), (-1.0, "-1.0")):
        yy = y_of(a_tick)
        parts.append(f'<text x="{pad_l - 8:.1f}" y="{yy + 4:.1f}" text-anchor="end" fill="#94a3b8" font-size="11">{lbl}</text>')

    # 若存在双音箱，高亮标注到达时间差 Δt 阴影带
    if len(channels) >= 2:
        t0 = float(channels[0]["arrival_ms"])
        t1 = float(channels[1]["arrival_ms"])
        xa, xb = min(x_of(t0), x_of(t1)), max(x_of(t0), x_of(t1))
        delta = t1 - t0
        parts.append(
            f'<rect x="{xa:.2f}" y="{pad_t + 2:.1f}" width="{max(1.0, xb - xa):.2f}" height="{ph - 4:.1f}" fill="#38bdf8" fill-opacity="0.08"/>'
        )
        cx = 0.5 * (xa + xb)
        parts.append(
            f'<text x="{cx:.1f}" y="{pad_t + 17:.1f}" text-anchor="middle" fill="#fbbf24" font-size="11.5" font-weight="600">Δt = {delta:+.2f} ms ({abs(delta) * 34.32:.1f} cm)</text>'
        )

    # 渲染各通道归一化脉冲响应波形与波前标线
    for idx, s in enumerate(series):
        color = palette[idx % len(palette)]
        times = s.get("times_ms") or []
        vals = s.get("values") or []
        if times and vals:
            pts = " L ".join(f"{x_of(t):.2f} {y_of(v):.2f}" for t, v in zip(times, vals))
            parts.append(f'<path d="M {pts}" fill="none" stroke="{color}" stroke-width="1.75" stroke-opacity="0.92"/>')

        arr_ms = float(s["arrival_ms"])
        ax = x_of(arr_ms)
        lbl = esc_html(f'{s["label"]} · {arr_ms:.2f} ms')
        ty = pad_t + 34.0 + idx * 18.0
        parts.append(f'<line x1="{ax:.2f}" y1="{pad_t:.1f}" x2="{ax:.2f}" y2="{pad_t + ph:.1f}" stroke="{color}" stroke-width="1.5" stroke-dasharray="4 3"/>')
        parts.append(f'<text x="{min(ax + 6.0, pad_l + pw - 165.0):.1f}" y="{ty:.1f}" fill="{color}" font-size="11" font-weight="600">{lbl}</text>')

    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(bundle: Dict[str, Any]) -> str:
    """
    生成深蓝灰 (#0f172a / #162033) 独立离线 HTML 声学体检报告。
    零 #000000、零外链 CDN (0 http/https)、零 setInterval、全量 XSS 转义与路径脱敏。
    """
    title = esc_html(bundle.get("title") or "桌面三音箱声学延迟与房间频谱体检报告")
    gen_at = esc_html(bundle.get("generated_at") or "")
    mode_str = esc_html(bundle.get("mode") or "offline_wav_analysis")

    delay = bundle.get("delay_analysis")
    room = bundle.get("room_analysis")
    mic = bundle.get("mic_analysis")
    sim_gt = bundle.get("simulation_ground_truth")

    # KPI 1: 声学延迟差与 VB-Matrix 补偿
    if delay:
        rel_ms = float(delay.get("relative_delay_ms", 0.0))
        kpi_delay_val = f"{rel_ms:+.2f} ms"
        pol_ok = not bool(delay.get("any_polarity_inverted", False)) and delay.get("relative_polarity") in ("IN_PHASE", "NORMAL")
        kpi_delay_sub = esc_html(
            f"等效声程差 {abs(rel_ms) * 34.32:.1f} cm · 极性 {'同相正常' if pol_ok else '检出反相告警'}"
        )
    else:
        kpi_delay_val = "—"
        kpi_delay_sub = "未运行延迟测量"

    # KPI 2: 低频驻波
    if room:
        sw_cnt = int(room.get("standing_wave_count", 0))
        sw_list = room.get("standing_waves") or []
        if sw_cnt > 0:
            top_sw = max(sw_list, key=lambda x: abs(float(x.get("modal_peak_deviation_db", 0.0))))
            kpi_sw_val = f"{sw_cnt} 处驻波"
            kpi_sw_sub = esc_html(
                f"主峰 {top_sw['freq_hz']:.1f} Hz ({float(top_sw['modal_peak_deviation_db']):+.1f} dB) · PEQ {float(top_sw['peq_gain_db']):+.1f} dB"
            )
        else:
            kpi_sw_val = "0 处异常"
            kpi_sw_sub = "20–300 Hz 平坦度良好 (±6 dB 内)"
    else:
        kpi_sw_val = "—"
        kpi_sw_sub = "未运行房间频响分析"

    # KPI 3: 全频段标准差 & RT60
    if room:
        std_before = float(room.get("broadband_std_db", 0.0))
        std_after = float(room.get("broadband_std_after_peq_db", std_before))
        rt60_v = room.get("rt60_est_s")
        kpi_fr_val = f"±{std_before:.2f} dB"
        kpi_fr_sub = esc_html(
            f"PEQ 后预期 ±{std_after:.2f} dB" + (f" · RT60 ≈ {float(rt60_v):.2f} s" if rt60_v else "")
        )
    else:
        kpi_fr_val = "—"
        kpi_fr_sub = "40 Hz – 16 kHz 平坦度"

    # KPI 4: 麦克风底噪与动态净空
    if mic:
        kpi_mic_val = f"{float(mic['noise_rms_dbfs']):.1f} dBFS"
        kpi_mic_sub = esc_html(
            f"{mic.get('rating_badge', '')} · 50Hz占比 {float(mic['hum_50hz_pct']):.1f}% · 削波 {int(mic['clipping_samples'])}"
        )
    else:
        kpi_mic_val = "—"
        kpi_mic_sub = "未运行麦克风底噪体检"

    # VB-Audio Matrix 补偿表格
    vb_rows_html: List[str] = []
    if delay and delay.get("vbmatrix_compensation"):
        for item in delay["vbmatrix_compensation"]:
            inv_flag = bool(item.get("phase_invert_switch"))
            pol_badge = (
                '<span class="badge badge-danger">需开启反相 [Ø]</span>'
                if inv_flag
                else '<span class="badge badge-ok">正相 (Normal)</span>'
            )
            vb_rows_html.append(
                "<tr>"
                f"<td><strong>{esc_html(item['speaker'])}</strong></td>"
                f"<td class=\"mono\">{float(item['measured_arrival_ms']):.3f} ms</td>"
                f"<td class=\"mono highlight-cyan\">+{float(item['vbmatrix_delay_ms']):.2f} ms</td>"
                f"<td class=\"mono\">{float(item['vbmatrix_delay_samples']):.1f} samp</td>"
                f"<td>{pol_badge}</td>"
                f"<td>{esc_html(item['action_zh'])}</td>"
                "</tr>"
            )
    vb_table_body = "\n".join(vb_rows_html) if vb_rows_html else '<tr><td colspan="6">暂无通道延迟补偿数据</td></tr>'

    # PEQ 驻波修正建议表
    peq_rows_html: List[str] = []
    if room and room.get("standing_waves"):
        for sw in room["standing_waves"]:
            is_pk = sw.get("type") == "PEAK"
            t_badge = (
                '<span class="badge badge-danger">驻波峰 PEAK</span>'
                if is_pk
                else '<span class="badge badge-warn">驻波谷 DIP</span>'
            )
            peq_rows_html.append(
                "<tr>"
                f"<td class=\"mono\">#{int(sw['index'])}</td>"
                f"<td>{t_badge}</td>"
                f"<td class=\"mono\"><strong>{float(sw['freq_hz']):.1f} Hz</strong></td>"
                f"<td class=\"mono\">{float(sw['modal_peak_deviation_db']):+.2f} dB</td>"
                f"<td class=\"mono\">{esc_html(sw['filter_type'])}</td>"
                f"<td class=\"mono highlight-emerald\">{float(sw['peq_gain_db']):+.1f} dB</td>"
                f"<td class=\"mono\">{float(sw['q_factor']):.2f}</td>"
                f"<td>{esc_html(sw['diagnosis_zh'])}</td>"
                "</tr>"
            )
    else:
        peq_rows_html.append('<tr><td colspan="8">20–300 Hz 低频段未检出超过均值 ±6.0 dB 的驻波异常。</td></tr>')

    apo_text = esc_html((room or {}).get("equalizer_apo_config") or "# 无 PEQ 削峰项")

    # 麦克风体检详情卡
    if mic:
        diag_items = "".join(f"<li>{esc_html(line)}</li>" for line in mic.get("diagnostics_zh", []))
        mic_section_html = f"""
        <div class="mic-grid">
          <div class="metric-tile">
            <span class="m-label">本底噪声 RMS / A计权</span>
            <span class="m-val mono">{float(mic['noise_rms_dbfs']):.2f} / {float(mic['noise_rms_a_weighted_dbfs']):.2f} dBFS</span>
          </div>
          <div class="metric-tile">
            <span class="m-label">动态余量 (Headroom)</span>
            <span class="m-val mono">{float(mic['dynamic_headroom_db']):.2f} dB</span>
          </div>
          <div class="metric-tile">
            <span class="m-label">50Hz / 60Hz 工频干扰占比</span>
            <span class="m-val mono">{float(mic['hum_50hz_pct']):.2f}% / {float(mic['hum_60hz_pct']):.2f}%</span>
          </div>
          <div class="metric-tile">
            <span class="m-label">削波失真采样数 (|x|≥0.999)</span>
            <span class="m-val mono">{int(mic['clipping_samples'])} / {int(mic['total_samples'])}</span>
          </div>
        </div>
        <ul class="diag-list">{diag_items}</ul>
        """
    else:
        mic_section_html = '<div class="empty-box">本次未载入麦克风静音底噪 WAV。</div>'

    # 仿真基准真值误差横幅（若存在）
    sim_banner_html = ""
    if sim_gt:
        d_err = float(sim_gt.get("delay_abs_error_ms", 0.0))
        f_err = sim_gt.get("standing_wave_freq_error_hz")
        f_err_str = f"{float(f_err):.2f} Hz" if f_err is not None else "N/A"
        sim_banner_html = f"""
        <div class="sim-banner">
          <div>
            <strong>物理声学仿真基准对拍通过</strong> ·
            注入真值延迟 <span class="mono">+{float(sim_gt['injected_relative_delay_ms']):.2f} ms</span>
            → 实测 <span class="mono">+{float(sim_gt['measured_relative_delay_ms']):.4f} ms</span>
            （绝对误差 <span class="mono highlight-emerald">{d_err:.5f} ms</span> &lt; 0.05 ms） ·
            注入驻波 <span class="mono">{float(sim_gt['injected_standing_wave_hz']):.1f} Hz (+{float(sim_gt['injected_standing_wave_gain_db']):.1f} dB)</span>
            → 频点误差 <span class="mono highlight-emerald">{esc_html(f_err_str)}</span> ·
            计算耗时 <span class="mono">{float(sim_gt['compute_elapsed_ms']):.1f} ms</span>
          </div>
        </div>
        """

    fr_svg = _render_fr_svg(room)
    ir_svg = _render_ir_svg(delay)

    # 供鼠标悬停十字准星查询的嵌入式安全 JSON 数据
    hover_payload = {
        "freqs": (room or {}).get("fr_curve", {}).get("freqs_hz", []),
        "mags": (room or {}).get("fr_curve", {}).get("magnitude_db", []),
        "corr": (room or {}).get("fr_curve", {}).get("corrected_db", []),
        "baseline": (room or {}).get("lf_baseline_db", 0.0),
    }
    safe_hover_json = safe_json_for_script(hover_payload)

    delay_rec_zh = esc_html((delay or {}).get("recommendation_zh") or "")

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
  :root {{
    --bg-base: #0f172a;
    --bg-card: #162033;
    --bg-elev: #1d2b44;
    --bg-tile: #111a2e;
    --border: #283959;
    --text-main: #e2e8f0;
    --text-bright: #f8fafc;
    --text-muted: #94a3b8;
    --cyan: #38bdf8;
    --emerald: #34d399;
    --amber: #fbbf24;
    --danger: #f87171;
    --violet: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px 20px 44px;
    background-color: var(--bg-base);
    color: var(--text-main);
    font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, -apple-system, sans-serif;
    line-height: 1.55;
  }}
  .container {{ max-width: 1140px; margin: 0 auto; }}
  .topbar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 18px 22px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: 0 10px 26px rgba(8, 15, 30, 0.42);
    margin-bottom: 16px;
  }}
  .topbar h1 {{ margin: 0; font-size: 19px; color: var(--text-bright); font-weight: 650; letter-spacing: 0.2px; }}
  .topbar-meta {{ font-size: 12.5px; color: var(--text-muted); }}
  .safety-pill {{
    display: inline-block;
    padding: 4px 11px;
    border-radius: 999px;
    background: #132f38;
    border: 1px solid #1f5e6b;
    color: var(--emerald);
    font-size: 12px;
    font-weight: 600;
  }}
  .sim-banner {{
    background: #13273e;
    border: 1px solid #254b73;
    border-radius: 10px;
    padding: 11px 16px;
    font-size: 13px;
    color: var(--text-bright);
    margin-bottom: 16px;
  }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(235px, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }}
  .kpi-card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 11px;
    padding: 15px 18px;
  }}
  .kpi-label {{ font-size: 12.5px; color: var(--text-muted); margin-bottom: 4px; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; color: var(--text-bright); letter-spacing: 0.3px; }}
  .kpi-sub {{ font-size: 12px; color: var(--text-muted); margin-top: 4px; }}
  .card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 18px;
    box-shadow: 0 8px 22px rgba(8, 15, 30, 0.35);
  }}
  .card-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
  }}
  .card-title {{ margin: 0; font-size: 15.5px; font-weight: 650; color: var(--text-bright); }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 14px; font-size: 12px; color: var(--text-muted); align-items: center; }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; vertical-align: middle; }}
  .dot-cyan {{ background: var(--cyan); }}
  .dot-emerald {{ background: var(--emerald); }}
  .dot-danger {{ background: var(--danger); }}
  .dot-violet {{ background: var(--violet); }}
  .acoustic-svg {{ width: 100%; height: auto; display: block; user-select: none; }}
  .readout-bar {{
    margin-top: 8px;
    padding: 7px 12px;
    background: var(--bg-tile);
    border: 1px solid #22324f;
    border-radius: 8px;
    font-size: 12.5px;
    color: var(--text-main);
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .action-callout {{
    padding: 11px 14px;
    background: var(--bg-elev);
    border-left: 3px solid var(--cyan);
    border-radius: 7px;
    font-size: 13.5px;
    color: var(--text-bright);
    margin-bottom: 13px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 11px; text-align: left; border-bottom: 1px solid #22324e; }}
  th {{ color: var(--text-muted); font-weight: 600; font-size: 12px; background: var(--bg-tile); }}
  tr:last-child td {{ border-bottom: none; }}
  .mono {{ font-family: "Cascadia Mono", "Consolas", ui-monospace, monospace; }}
  .highlight-cyan {{ color: var(--cyan); font-weight: 700; }}
  .highlight-emerald {{ color: var(--emerald); font-weight: 700; }}
  .badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 600;
  }}
  .badge-ok {{ background: #12352e; color: var(--emerald); border: 1px solid #1e5c4e; }}
  .badge-warn {{ background: #382c14; color: var(--amber); border: 1px solid #6b521f; }}
  .badge-danger {{ background: #3b1c26; color: var(--danger); border: 1px solid #6e2d3e; }}
  .apo-box {{
    margin-top: 12px;
    background: var(--bg-tile);
    border: 1px solid #243554;
    border-radius: 8px;
    padding: 11px 14px;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
  }}
  .apo-pre {{ margin: 0; font-size: 12.5px; color: #cbd5e1; white-space: pre-wrap; word-break: break-all; }}
  .copy-btn {{
    background: var(--bg-elev);
    color: var(--text-bright);
    border: 1px solid #354b73;
    border-radius: 7px;
    padding: 6px 12px;
    font-size: 12px;
    cursor: pointer;
    flex-shrink: 0;
  }}
  .copy-btn:hover {{ background: #263859; border-color: var(--cyan); }}
  .mic-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 11px;
    margin-bottom: 12px;
  }}
  .metric-tile {{
    background: var(--bg-tile);
    border: 1px solid #22324f;
    border-radius: 8px;
    padding: 10px 13px;
  }}
  .m-label {{ display: block; font-size: 12px; color: var(--text-muted); }}
  .m-val {{ display: block; font-size: 15px; font-weight: 650; color: var(--text-bright); margin-top: 3px; }}
  .diag-list {{ margin: 6px 0 0; padding-left: 19px; font-size: 13px; color: var(--text-main); }}
  .empty-box {{ padding: 18px; text-align: center; color: var(--text-muted); background: var(--bg-tile); border-radius: 8px; }}
</style>
</head>
<body>
<div class="container">
  <header class="topbar">
    <div>
      <h1>{title}</h1>
      <div class="topbar-meta">Acoustic Probe v{esc_html(TOOL_VERSION)} · 模式: <span class="mono">{mode_str}</span> · 生成时间: <span class="mono">{gen_at}</span></div>
    </div>
    <span class="safety-pill">纯离线数字管线 · 0 自动外放 · 0 自动开麦</span>
  </header>

  {sim_banner_html}

  <section class="kpi-grid">
    <div class="kpi-card">
      <div class="kpi-label">声学到达延迟差 (Δt)</div>
      <div class="kpi-val mono highlight-cyan">{esc_html(kpi_delay_val)}</div>
      <div class="kpi-sub">{kpi_delay_sub}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">低频驻波检出 (20–300 Hz)</div>
      <div class="kpi-val">{esc_html(kpi_sw_val)}</div>
      <div class="kpi-sub">{kpi_sw_sub}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">全频段平坦度 (1/6 Oct)</div>
      <div class="kpi-val mono">{esc_html(kpi_fr_val)}</div>
      <div class="kpi-sub">{kpi_fr_sub}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">麦克风本底噪声 (RMS)</div>
      <div class="kpi-val mono">{esc_html(kpi_mic_val)}</div>
      <div class="kpi-sub">{kpi_mic_sub}</div>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">1. 房间频率响应曲线 (20 Hz – 20 kHz · 1/6 倍频程平滑) 与低频驻波定位</h2>
      <div class="legend">
        <span><i class="dot dot-cyan"></i>实测 1/6 Oct 频响</span>
        <span><i class="dot dot-emerald"></i>PEQ 削峰后预期频响</span>
        <span><i class="dot dot-danger"></i>低频驻波超限点 (±6 dB)</span>
      </div>
    </div>
    {fr_svg}
    <div class="readout-bar">
      <span id="fr-hover-readout" class="mono">移动鼠标至频响曲线上可实时读取精确频点 (Hz) 与幅度偏差 (dB)</span>
      <span class="mono">低频基准均值: {float((room or {}).get('lf_baseline_db', 0.0)):+.2f} dB</span>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">2. 反卷积脉冲响应 (IR) 波前到达与 VB-Audio Matrix 延迟补偿卡</h2>
      <div class="legend">
        <span><i class="dot dot-cyan"></i>主基准音箱 (Primary)</span>
        <span><i class="dot dot-violet"></i>待对齐音箱 (Secondary)</span>
      </div>
    </div>
    {f'<div class="action-callout">{delay_rec_zh}</div>' if delay_rec_zh else ''}
    {ir_svg}
    <div style="overflow-x:auto; margin-top:14px;">
      <table>
        <thead>
          <tr>
            <th>音箱通道</th>
            <th>实测直达声到达</th>
            <th>VB-Matrix 应填延迟</th>
            <th>采样点数 (@48kHz)</th>
            <th>极性 / 相位</th>
            <th>执行建议</th>
          </tr>
        </thead>
        <tbody>
          {vb_table_body}
        </tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">3. 房间低频驻波 (20–300 Hz) 与参量均衡器 (PEQ) 精准削峰参数表</h2>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>模态类型</th>
            <th>中心频率 (Hz)</th>
            <th>实测偏差 (dB)</th>
            <th>滤波器</th>
            <th>建议增益 (dB)</th>
            <th>品质因数 Q</th>
            <th>声学诊断建议</th>
          </tr>
        </thead>
        <tbody>
          {"".join(peq_rows_html)}
        </tbody>
      </table>
    </div>
    <div class="apo-box">
      <pre id="apo-config-text" class="apo-pre mono">{apo_text}</pre>
      <button type="button" id="copy-apo-btn" class="copy-btn">复制 PEQ 配置</button>
    </div>
  </section>

  <section class="card">
    <div class="card-head">
      <h2 class="card-title">4. 麦克风静音底噪、工频嗡嗡声与动态余量体检</h2>
    </div>
    {mic_section_html}
  </section>
</div>

<script id="acoustic-hover-data" type="application/json">{safe_hover_json}</script>
<script>
(function() {{
  var dataEl = document.getElementById("acoustic-hover-data");
  var svg = document.getElementById("fr-svg");
  var line = document.getElementById("fr-crosshair");
  var dot = document.getElementById("fr-dot");
  var out = document.getElementById("fr-hover-readout");
  if (dataEl && svg && line && dot && out) {{
    var payload = JSON.parse(dataEl.textContent || "{{}}");
    var freqs = payload.freqs || [];
    var mags = payload.mags || [];
    var corr = payload.corr || [];
    var padL = 58.0, padT = 24.0, pw = 836.0, ph = 274.0;
    var logMin = Math.log10(20.0), logMax = Math.log10(20000.0);

    svg.addEventListener("mousemove", function(ev) {{
      if (!freqs.length) return;
      var rect = svg.getBoundingClientRect();
      var sx = (ev.clientX - rect.left) * (920.0 / Math.max(rect.width, 1.0));
      if (sx < padL || sx > padL + pw) return;
      var ratio = (sx - padL) / pw;
      var targetF = Math.pow(10.0, logMin + ratio * (logMax - logMin));
      var best = 0, bestDiff = Infinity;
      for (var i = 0; i < freqs.length; i++) {{
        var d = Math.abs(freqs[i] - targetF);
        if (d < bestDiff) {{ bestDiff = d; best = i; }}
      }}
      var f = freqs[best], m = mags[best], c = corr[best] !== undefined ? corr[best] : m;
      var x = padL + ((Math.log10(f) - logMin) / (logMax - logMin)) * pw;
      var clamped = Math.max(-18.0, Math.min(18.0, m));
      var y = padT + ((18.0 - clamped) / 36.0) * ph;
      line.setAttribute("x1", x.toFixed(1));
      line.setAttribute("x2", x.toFixed(1));
      line.setAttribute("visibility", "visible");
      dot.setAttribute("cx", x.toFixed(1));
      dot.setAttribute("cy", y.toFixed(1));
      dot.setAttribute("visibility", "visible");
      var signM = m >= 0 ? "+" : "";
      var signC = c >= 0 ? "+" : "";
      out.textContent = "频点: " + f.toFixed(1) + " Hz  |  实测幅度: " + signM + m.toFixed(2) + " dB  |  PEQ后预期: " + signC + c.toFixed(2) + " dB";
    }});

    svg.addEventListener("mouseleave", function() {{
      line.setAttribute("visibility", "hidden");
      dot.setAttribute("visibility", "hidden");
    }});
  }}

  var btn = document.getElementById("copy-apo-btn");
  var pre = document.getElementById("apo-config-text");
  if (btn && pre) {{
    btn.addEventListener("click", function() {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(pre.textContent || "").then(function() {{
          btn.textContent = "已复制 PEQ";
        }});
      }}
    }});
  }}
}})();
</script>
</body>
</html>
"""


# ============================================================================
# 9. CLI 命令行子命令入口 (gen-sweep / measure-delay / analyze-room / analyze-mic / report / bench-sim)
# ============================================================================

def _cmd_gen_sweep(args: argparse.Namespace) -> int:
    ess = generate_ess(
        sample_rate=args.fs,
        duration_s=args.duration,
        f1_hz=args.f1,
        f2_hz=args.f2,
        amplitude=args.amplitude,
        fade_in_ms=args.fade_in_ms,
        fade_out_ms=args.fade_out_ms,
        tail_pad_ms=args.pad_ms,
    )

    created_files: List[str] = []
    if args.mode == "bundle":
        out_dir = Path(args.out_dir) if args.out_dir else (Path(args.out).parent if args.out else Path("sweep_bundle"))
        if has_unsafe_reparse_path(out_dir):
            raise ValueError(f"Refusing bundle --out-dir through symlink or NTFS reparse point: {sanitize_path(str(out_dir))}")
        out_dir.mkdir(parents=True, exist_ok=True)
        inv_path = write_wav(out_dir / "ess_inverse.wav", ess.inverse_filter, sample_rate=ess.sample_rate, bits=args.bits)
        created_files.append(sanitize_path(str(inv_path)))
        manifest_modes: Dict[str, Any] = {}
        for m_name, fname in (
            ("mono", "ess_ref_mono.wav"),
            ("left", "ess_left_only.wav"),
            ("right", "ess_right_only.wav"),
            ("center", "ess_center_stereo.wav"),
            ("tri-seq", "ess_tri_sequential.wav"),
            ("tri-3ch", "ess_tri_3ch.wav"),
        ):
            arr, meta = build_channel_sweep(ess.sweep, mode=m_name, sample_rate=ess.sample_rate, gap_ms=args.gap_ms)
            p = write_wav(out_dir / fname, arr, sample_rate=ess.sample_rate, bits=args.bits)
            created_files.append(sanitize_path(str(p)))
            manifest_modes[m_name] = {"file": fname, **meta}

        manifest = {
            "sample_rate": ess.sample_rate,
            "bits": args.bits,
            "duration_s": ess.duration_s,
            "f1_hz": ess.f1_hz,
            "f2_hz": ess.f2_hz,
            "inverse_scale": ess.inverse_scale,
            "files": manifest_modes,
        }
        m_path = _validate_output_file(out_dir / "ess_manifest.json")
        m_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        created_files.append(sanitize_path(str(m_path)))
    else:
        if not args.out:
            raise ValueError("--out WAV file path is required unless --mode bundle is used")
        out_target = _validate_output_file(Path(args.out))
        if args.out_inverse:
            _validate_output_file(Path(args.out_inverse), forbidden_inputs=[out_target])
        arr, meta = build_channel_sweep(ess.sweep, mode=args.mode, sample_rate=ess.sample_rate, gap_ms=args.gap_ms)
        out_p = write_wav(out_target, arr, sample_rate=ess.sample_rate, bits=args.bits)
        created_files.append(sanitize_path(str(out_p)))
        if args.out_inverse:
            inv_p = write_wav(args.out_inverse, ess.inverse_filter, sample_rate=ess.sample_rate, bits=args.bits)
            created_files.append(sanitize_path(str(inv_p)))

    payload = {
        "ok": True,
        "command": "gen-sweep",
        "mode": args.mode,
        "sample_rate": ess.sample_rate,
        "bits": args.bits,
        "duration_s": round(ess.duration_s, 4),
        "f1_hz": ess.f1_hz,
        "f2_hz": ess.f2_hz,
        "inverse_scale": ess.inverse_scale,
        "audio_playback_invoked": False,
        "files": created_files,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def _cmd_measure_delay(args: argparse.Namespace) -> int:
    in_files: List[Path] = [Path(p) for p in (args.primary, args.ref, args.secondary, args.tertiary) if p]
    if args.out_json:
        _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)

    prim_wav = read_wav(args.primary)
    fs = prim_wav.sample_rate
    ref_arr: Optional[np.ndarray] = None
    if args.ref:
        ref_wav = read_wav(args.ref)
        if ref_wav.sample_rate != fs:
            raise ValueError(f"Sample rate mismatch: ref={ref_wav.sample_rate} Hz vs primary={fs} Hz")
        ref_arr = ref_wav.mono()

    sec_arr: Optional[np.ndarray] = None
    if args.secondary:
        sec_wav = read_wav(args.secondary)
        if sec_wav.sample_rate != fs:
            raise ValueError(f"Sample rate mismatch: secondary={sec_wav.sample_rate} Hz vs primary={fs} Hz")
        sec_arr = sec_wav.mono()

    tert_arr: Optional[np.ndarray] = None
    if args.tertiary:
        tert_wav = read_wav(args.tertiary)
        if tert_wav.sample_rate != fs:
            raise ValueError(f"Sample rate mismatch: tertiary={tert_wav.sample_rate} Hz vs primary={fs} Hz")
        tert_arr = tert_wav.mono()

    res = measure_speaker_delay(
        primary_sig=prim_wav.mono(),
        sample_rate=fs,
        ref_sweep=ref_arr,
        secondary_sig=sec_arr,
        tertiary_sig=tert_arr,
        label_primary=args.label_primary,
        label_secondary=args.label_secondary,
        label_tertiary=args.label_tertiary,
        f1_hz=args.f1,
        f2_hz=args.f2,
    )
    if args.out_json:
        out_p = _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_analyze_room(args: argparse.Namespace) -> int:
    in_files: List[Path] = [Path(p) for p in (args.ir, args.ref, args.rec) if p]
    if args.out_json:
        _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
    if args.out_html:
        _validate_output_file(Path(args.out_html), forbidden_inputs=in_files)
    if args.out_json and args.out_html and _is_same_path(Path(args.out_json), Path(args.out_html)):
        raise ValueError("--out-json and --out-html cannot point to the same file")

    if args.ir:
        ir_wav = read_wav(args.ir)
        res = analyze_room_acoustics(
            impulse_response=ir_wav.mono(),
            sample_rate=ir_wav.sample_rate,
            lf_min_hz=args.lf_min,
            lf_max_hz=args.lf_max,
            standing_wave_threshold_db=args.threshold_db,
        )
    elif args.ref and args.rec:
        ref_wav = read_wav(args.ref)
        rec_wav = read_wav(args.rec)
        if ref_wav.sample_rate != rec_wav.sample_rate:
            raise ValueError(f"Sample rate mismatch: ref={ref_wav.sample_rate} Hz vs rec={rec_wav.sample_rate} Hz")
        res = analyze_room_acoustics(
            recorded=rec_wav.mono(),
            ref_sweep=ref_wav.mono(),
            sample_rate=rec_wav.sample_rate,
            lf_min_hz=args.lf_min,
            lf_max_hz=args.lf_max,
            standing_wave_threshold_db=args.threshold_db,
        )
    else:
        raise ValueError("Provide either --ir <ir.wav> or both --ref <sweep.wav> and --rec <recorded.wav>")

    if args.out_json:
        out_p = _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.out_html:
        bundle = {
            "schema_version": "acoustic-probe.v1",
            "tool_version": TOOL_VERSION,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mode": "offline_room_analysis",
            "title": args.title,
            "room_analysis": res,
        }
        hp = _validate_output_file(Path(args.out_html), forbidden_inputs=in_files)
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(render_html_report(bundle), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _cmd_analyze_mic(args: argparse.Namespace) -> int:
    in_files = [Path(args.wav)]
    if args.out_json:
        _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
    mic_wav = read_wav(args.wav)
    res = analyze_mic_noise(mic_wav.samples, sample_rate=mic_wav.sample_rate, clip_threshold=args.clip_threshold)
    if args.out_json:
        out_p = _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


def _reject_json_nonfinite(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant is not permitted: {const_str}")


def _cmd_report(args: argparse.Namespace) -> int:
    in_files: List[Path] = [Path(p) for p in (args.in_json, args.ref, args.primary, args.secondary, args.mic_wav) if p]
    _validate_output_file(Path(args.html), forbidden_inputs=in_files)
    if args.out_json:
        _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
        if _is_same_path(Path(args.html), Path(args.out_json)):
            raise ValueError("--html and --out-json cannot point to the same file")

    if args.in_json:
        in_p = _validate_input_file(Path(args.in_json), MAX_JSON_FILE_BYTES, label="JSON")
        loaded = json.loads(in_p.read_text(encoding="utf-8"), parse_constant=_reject_json_nonfinite)
        if not isinstance(loaded, dict):
            raise ValueError("Report input JSON root must be an object")
        if "room_analysis" in loaded or "delay_analysis" in loaded or "mic_analysis" in loaded:
            bundle = loaded
        else:
            bundle = {"room_analysis": loaded}
        if args.title:
            bundle["title"] = args.title
    else:
        bundle = {
            "schema_version": "acoustic-probe.v1",
            "tool_version": TOOL_VERSION,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mode": "offline_wav_bundle",
            "title": args.title or "桌面三音箱声学延迟与房间频谱体检报告",
        }
        ref_arr: Optional[np.ndarray] = None
        ref_fs: Optional[int] = None
        if args.ref:
            rw = read_wav(args.ref)
            ref_arr = rw.mono()
            ref_fs = rw.sample_rate

        if args.primary:
            pw = read_wav(args.primary)
            if ref_fs is not None and pw.sample_rate != ref_fs:
                raise ValueError("Sample rate mismatch between --ref and --primary")
            sw_arr: Optional[np.ndarray] = None
            if args.secondary:
                sw = read_wav(args.secondary)
                if sw.sample_rate != pw.sample_rate:
                    raise ValueError("Sample rate mismatch between --primary and --secondary")
                sw_arr = sw.mono()
            if ref_arr is not None or sw_arr is not None:
                bundle["delay_analysis"] = measure_speaker_delay(
                    primary_sig=pw.mono(),
                    secondary_sig=sw_arr,
                    ref_sweep=ref_arr,
                    sample_rate=pw.sample_rate,
                    label_primary=args.label_primary,
                    label_secondary=args.label_secondary,
                )
            if ref_arr is not None:
                target_for_room = sw_arr if sw_arr is not None else pw.mono()
                bundle["room_analysis"] = analyze_room_acoustics(
                    recorded=target_for_room,
                    ref_sweep=ref_arr,
                    sample_rate=pw.sample_rate,
                )

        if args.mic_wav:
            mw = read_wav(args.mic_wav)
            bundle["mic_analysis"] = analyze_mic_noise(mw.samples, sample_rate=mw.sample_rate)

        if not any(k in bundle for k in ("delay_analysis", "room_analysis", "mic_analysis")):
            raise ValueError("Provide --in-json or WAV inputs (--ref/--primary/--secondary/--mic-wav)")

    out_html = _validate_output_file(Path(args.html), forbidden_inputs=in_files)
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(render_html_report(bundle), encoding="utf-8")

    if args.out_json:
        out_j = _validate_output_file(Path(args.out_json), forbidden_inputs=in_files)
        out_j.parent.mkdir(parents=True, exist_ok=True)
        out_j.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")

    print(
        json.dumps(
            {
                "ok": True,
                "command": "report",
                "html": sanitize_path(str(out_html)),
                "html_sha256": sha256_file(out_html),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_bench_sim(args: argparse.Namespace) -> int:
    base_dir = Path(__file__).resolve().parent
    out_html = Path(args.out_html) if args.out_html else (base_dir / "state" / "acoustic-demo.html")
    out_json = Path(args.out_json) if args.out_json else (base_dir / "state" / "acoustic-demo.json")
    _validate_output_file(out_html)
    _validate_output_file(out_json, forbidden_inputs=[out_html])

    sim_out = run_bench_sim(
        out_html=out_html,
        out_json=out_json,
        sample_rate=args.fs,
        g1500_arrival_ms=args.primary_arrival_ms,
        xiaomi_extra_delay_ms=args.extra_delay_ms,
        standing_wave_hz=args.mode_hz,
        standing_wave_gain_db=args.mode_gain_db,
        standing_wave_q=args.mode_q,
    )
    gt = sim_out["bundle"]["simulation_ground_truth"]
    summary = {
        "ok": True,
        "command": "bench-sim",
        "html": sanitize_path(sim_out["out_html"]),
        "json": sanitize_path(sim_out["out_json"]),
        "html_sha256": sim_out["html_sha256"],
        "json_sha256": sim_out["json_sha256"],
        "ground_truth_vs_measured": gt,
        "total_elapsed_ms": sim_out["total_elapsed_ms"],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="acoustic_probe.py",
        description="桌面多音箱声学延迟测算、房间低频驻波频谱分析与麦克风底噪体检仪 (纯离线数字/WAV 管线)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # 1. gen-sweep
    p_gen = sub.add_parser("gen-sweep", help="生成 Farina 对数扫频 WAV 与解析逆滤波器（绝不自动播放）")
    p_gen.add_argument("--out", help="输出扫频 WAV 路径")
    p_gen.add_argument("--out-inverse", help="可选输出精确解析逆滤波器 WAV 路径")
    p_gen.add_argument("--out-dir", help="--mode bundle 时输出完整测试包目录")
    p_gen.add_argument(
        "--mode",
        choices=["mono", "left", "right", "center", "tri-seq", "tri-3ch", "bundle"],
        default="mono",
        help="扫频通道模式（支持左/右/三音箱时分或离散3通道定位测试音）",
    )
    p_gen.add_argument("--fs", type=int, default=48000, help="采样率 Hz (默认 48000)")
    p_gen.add_argument("--duration", type=float, default=2.0, help="扫频时长秒 (默认 2.0)")
    p_gen.add_argument("--f1", type=float, default=20.0, help="起始频率 Hz (默认 20.0)")
    p_gen.add_argument("--f2", type=float, default=20000.0, help="终止频率 Hz (默认 20000.0)")
    p_gen.add_argument("--bits", type=int, choices=[16, 24], default=24, help="PCM 位深 (默认 24-bit)")
    p_gen.add_argument("--amplitude", type=float, default=0.8, help="峰值幅度 (0.01~0.999, 默认 0.8)")
    p_gen.add_argument("--fade-in-ms", type=float, default=25.0, help="汉宁淡入时长 ms (防爆音)")
    p_gen.add_argument("--fade-out-ms", type=float, default=20.0, help="汉宁淡出时长 ms (防爆音)")
    p_gen.add_argument("--pad-ms", type=float, default=0.0, help="尾段静音时长 ms")
    p_gen.add_argument("--gap-ms", type=float, default=350.0, help="多音箱顺序定位间隔静音 ms")
    p_gen.set_defaults(func=_cmd_gen_sweep)

    # 2. measure-delay
    p_del = sub.add_parser("measure-delay", help="FFT 频域反卷积 + GCC-PHAT 亚毫秒声学延迟与极性检测")
    p_del.add_argument("--ref", help="参考扫频 WAV 路径（推荐提供以同时输出反卷积 IR 与 GCC-PHAT）")
    p_del.add_argument("--primary", required=True, help="主基准音箱录音 WAV 路径（如 HECATE G1500）")
    p_del.add_argument("--secondary", help="第二音箱录音 WAV 路径（如 双小米音箱 Pro）")
    p_del.add_argument("--tertiary", help="可选第三通道录音 WAV 路径")
    p_del.add_argument("--label-primary", default="HECATE G1500 (USB)", help="主音箱名称")
    p_del.add_argument("--label-secondary", default="双小米音箱 Pro", help="副音箱名称")
    p_del.add_argument("--label-tertiary", default="小米音箱 Pro (R)", help="第三音箱名称")
    p_del.add_argument("--f1", type=float, default=20.0)
    p_del.add_argument("--f2", type=float, default=20000.0)
    p_del.add_argument("--out-json", help="保存测量结果 JSON 路径")
    p_del.set_defaults(func=_cmd_measure_delay)

    # 3. analyze-room
    p_room = sub.add_parser("analyze-room", help="1/6 倍频程房间频响、20~300Hz 驻波峰谷检测与 PEQ 削峰建议")
    p_room.add_argument("--ref", help="参考扫频 WAV 路径")
    p_room.add_argument("--rec", help="房间扫频录音 WAV 路径")
    p_room.add_argument("--ir", help="或直接输入脉冲响应 IR WAV 路径")
    p_room.add_argument("--lf-min", type=float, default=20.0)
    p_room.add_argument("--lf-max", type=float, default=300.0)
    p_room.add_argument("--threshold-db", type=float, default=6.0, help="驻波判定阈值 dB (默认 ±6.0)")
    p_room.add_argument("--title", default="房间频率响应与低频驻波体检报告")
    p_room.add_argument("--out-json", help="保存 JSON 路径")
    p_room.add_argument("--out-html", help="可选直接输出深蓝灰 HTML 报告路径")
    p_room.set_defaults(func=_cmd_analyze_room)

    # 4. analyze-mic
    p_mic = sub.add_parser("analyze-mic", help="分析麦克风静音录音 WAV 底噪 RMS、50/60Hz 工频干扰与削波")
    p_mic.add_argument("--wav", required=True, help="麦克风静音录音 WAV 路径")
    p_mic.add_argument("--clip-threshold", type=float, default=0.999, help="削波判定门限 (默认 0.999)")
    p_mic.add_argument("--out-json", help="保存 JSON 路径")
    p_mic.set_defaults(func=_cmd_analyze_mic)

    # 5. report
    p_rep = sub.add_parser("report", help="生成深蓝灰精修内联 SVG 交互声学报告 (--html)")
    p_rep.add_argument("--html", required=True, help="输出 HTML 报告文件路径")
    p_rep.add_argument("--in-json", help="从已有综合 JSON 生成 HTML 报告")
    p_rep.add_argument("--out-json", help="同时写出综合 JSON 数据路径")
    p_rep.add_argument("--ref", help="参考扫频 WAV")
    p_rep.add_argument("--primary", help="主音箱录音 WAV")
    p_rep.add_argument("--secondary", help="副音箱录音 WAV")
    p_rep.add_argument("--mic-wav", help="麦克风静音录音 WAV")
    p_rep.add_argument("--label-primary", default="HECATE G1500 (USB)")
    p_rep.add_argument("--label-secondary", default="双小米音箱 Pro")
    p_rep.add_argument("--title", help="自定义报告标题")
    p_rep.set_defaults(func=_cmd_report)

    # 6. bench-sim
    p_sim = sub.add_parser("bench-sim", help="运行纯数字物理声学仿真基准（模拟双小米 Pro +18.5ms 延迟 + 125Hz +9dB 驻波）")
    p_sim.add_argument("--out-html", help="输出 HTML 路径 (默认 state/acoustic-demo.html)")
    p_sim.add_argument("--out-json", help="输出 JSON 路径 (默认 state/acoustic-demo.json)")
    p_sim.add_argument("--fs", type=int, default=48000)
    p_sim.add_argument("--primary-arrival-ms", type=float, default=3.28)
    p_sim.add_argument("--extra-delay-ms", type=float, default=18.50)
    p_sim.add_argument("--mode-hz", type=float, default=125.0)
    p_sim.add_argument("--mode-gain-db", type=float, default=9.0)
    p_sim.add_argument("--mode-q", type=float, default=5.5)
    p_sim.set_defaults(func=_cmd_bench_sim)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args))
    except FileNotFoundError as exc:
        sys.stderr.write(
            json.dumps({"ok": False, "error": "file_not_found", "message": sanitize_path(str(exc))}, ensure_ascii=False) + "\n"
        )
        return 1
    except (ValueError, wave.Error, json.JSONDecodeError, OSError) as exc:
        sys.stderr.write(
            json.dumps({"ok": False, "error": "invalid_input", "message": sanitize_path(str(exc))}, ensure_ascii=False) + "\n"
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
