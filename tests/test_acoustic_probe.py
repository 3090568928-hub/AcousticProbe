#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_acoustic_probe.py — 桌面三音箱声学延迟与房间频谱体检仪全量离线单元测试 (22 项)
严格遵守：0 扬声器外放、0 麦克风开麦、0 字节码残留 (sys.dont_write_bytecode = True)。
"""

import sys

sys.dont_write_bytecode = True

import ast
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

import numpy as np

REPO_DIR = Path(os.path.realpath(__file__)).parent.parent
THIS_DIR = REPO_DIR
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

import acoustic_probe as ap  # noqa: E402


class TestAcousticProbeSuite(unittest.TestCase):
    """覆盖 ESS 扫频、24/16-bit WAV、亚毫秒反卷积/GCC-PHAT、反相、低频驻波 PEQ、底噪工频削波、HTML 安全与 CLI 退出码。"""

    @classmethod
    def setUpClass(cls) -> None:
        cls.fs = 48000
        cls.ess = ap.generate_ess(
            sample_rate=cls.fs,
            duration_s=1.5,
            f1_hz=20.0,
            f2_hz=20000.0,
            amplitude=0.80,
            fade_in_ms=25.0,
            fade_out_ms=20.0,
        )

    def test_01_ess_generation_and_fade_envelope(self) -> None:
        s = self.ess.sweep
        self.assertEqual(s.shape, (int(1.5 * self.fs),))
        self.assertLessEqual(float(np.max(np.abs(s))), 0.80001)
        self.assertGreater(float(np.max(np.abs(s))), 0.79)
        # 汉宁淡入淡出首尾采样点严格归零防爆音
        self.assertAlmostEqual(float(s[0]), 0.0, places=9)
        self.assertAlmostEqual(float(s[-1]), 0.0, places=9)

    def test_02_farina_inverse_filter_unity_deconvolution(self) -> None:
        s = self.ess.sweep
        f_inv = self.ess.inverse_filter * self.ess.inverse_scale
        n_fft = ap.next_pow2(s.shape[0] + f_inv.shape[0])
        S = np.fft.rfft(s, n=n_fft)
        F = np.fft.rfft(f_inv, n=n_fft)
        conv = np.fft.irfft(S * F, n=n_fft)
        peak_idx = int(np.argmax(np.abs(conv)))
        # 线性卷积主脉冲精确位于 N - 1
        self.assertEqual(peak_idx, s.shape[0] - 1)
        # 通带 [100 Hz, 12 kHz] 传递函数平坦度接近 0 dB (|S*F| ≈ 1.0)
        freqs = np.fft.rfftfreq(n_fft, d=1.0 / float(self.fs))
        mid = (freqs >= 120.0) & (freqs <= 12000.0)
        tf_db = 20.0 * np.log10(np.maximum(np.abs(S[mid] * F[mid]), 1e-12))
        self.assertLess(abs(float(np.median(tf_db))), 0.35)
        self.assertLess(float(np.std(tf_db)), 0.35)

    def test_03_wav_24bit_pcm_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sweep24.wav"
            ap.write_wav(p, self.ess.sweep, sample_rate=self.fs, bits=24)
            loaded = ap.read_wav(p)
            self.assertEqual(loaded.sample_rate, self.fs)
            self.assertEqual(loaded.channels, 1)
            self.assertEqual(loaded.sample_width_bytes, 3)
            err = loaded.samples - self.ess.sweep
            snr_db = 20.0 * math.log10(float(np.std(self.ess.sweep)) / max(float(np.std(err)), 1e-15))
            self.assertGreater(snr_db, 132.0)

    def test_04_wav_16bit_and_multichannel_localization_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            arr_l, meta_l = ap.build_channel_sweep(self.ess.sweep, mode="left", sample_rate=self.fs)
            p_l = ap.write_wav(tdir / "left16.wav", arr_l, sample_rate=self.fs, bits=16)
            w_l = ap.read_wav(p_l)
            self.assertEqual(w_l.channels, 2)
            self.assertEqual(w_l.sample_width_bytes, 2)
            self.assertEqual(meta_l["layout"], "stereo_left_only")
            self.assertGreater(float(np.max(np.abs(w_l.samples[:, 0]))), 0.75)
            self.assertEqual(float(np.max(np.abs(w_l.samples[:, 1]))), 0.0)

            arr_r, _ = ap.build_channel_sweep(self.ess.sweep, mode="right", sample_rate=self.fs)
            self.assertEqual(float(np.max(np.abs(arr_r[:, 0]))), 0.0)
            self.assertGreater(float(np.max(np.abs(arr_r[:, 1]))), 0.75)

            arr_3ch, meta_3ch = ap.build_channel_sweep(self.ess.sweep, mode="tri-3ch", sample_rate=self.fs, gap_ms=100.0)
            p_3 = ap.write_wav(tdir / "tri3ch.wav", arr_3ch, sample_rate=self.fs, bits=24)
            w_3 = ap.read_wav(p_3)
            self.assertEqual(w_3.channels, 3)
            self.assertEqual(len(meta_3ch["segments"]), 3)

    def test_05_ideal_subsample_delay_precision_under_005ms(self) -> None:
        # 14.35 ms @ 48 kHz = 688.80 samples (非整数亚采样延迟)
        target_ms = 14.35
        delayed = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=target_ms, sample_rate=self.fs)
        ir_res = ap.deconvolve_ir(self.ess.sweep, delayed, sample_rate=self.fs)
        gcc_res = ap.gcc_phat_delay(self.ess.sweep, delayed, sample_rate=self.fs)
        self.assertLess(abs(ir_res.arrival_ms - target_ms), 0.01)
        self.assertLess(abs(gcc_res.delay_ms - target_ms), 0.01)
        self.assertEqual(ir_res.polarity, 1)

    def test_06_delay_14_35ms_with_heavy_room_reverb_and_noise(self) -> None:
        # 人工注入精确 14.35 ms 延迟 + 全频宽早期反射 + 房间混响 (RT60=0.32s) + 宽带环境噪声 (-42 dBFS)
        target_ms = 14.35
        noisy_reverb_sig = ap.simulate_room_channel(
            self.ess.sweep,
            delay_ms=target_ms,
            sample_rate=self.fs,
            polarity=1,
            standing_waves=[(115.0, 8.5, 5.0)],
            reverb_rt60_s=0.32,
            reverb_level_db=-11.0,
            noise_dbfs=-42.0,
            highpass_reflections=False,
            seed=42,
        )
        ir_res = ap.deconvolve_ir(self.ess.sweep, noisy_reverb_sig, sample_rate=self.fs)
        gcc_res = ap.gcc_phat_delay(self.ess.sweep, noisy_reverb_sig, sample_rate=self.fs)
        self.assertLess(abs(ir_res.arrival_ms - target_ms), 0.05)
        self.assertLess(abs(gcc_res.delay_ms - target_ms), 0.05)

    def test_07_dual_speaker_vbmatrix_compensation_routing(self) -> None:
        g1500 = ap.simulate_room_channel(self.ess.sweep, delay_ms=3.40, sample_rate=self.fs, noise_dbfs=-55.0, seed=101)
        xiaomi = ap.simulate_room_channel(self.ess.sweep, delay_ms=21.90, sample_rate=self.fs, noise_dbfs=-55.0, seed=102)
        rep = ap.measure_speaker_delay(
            primary_sig=g1500,
            secondary_sig=xiaomi,
            ref_sweep=self.ess.sweep,
            sample_rate=self.fs,
            label_primary="HECATE G1500",
            label_secondary="双小米音箱 Pro",
        )
        self.assertLess(abs(float(rep["relative_delay_ms"]) - 18.50), 0.05)
        self.assertEqual(rep["relative_polarity"], "IN_PHASE")
        comp = rep["vbmatrix_compensation"]
        # G1500 更快，应在 VB-Matrix 中填入 +18.50 ms；小米 Pro 更慢，保持 0.00 ms
        self.assertAlmostEqual(float(comp[0]["vbmatrix_delay_ms"]), 18.50, delta=0.05)
        self.assertAlmostEqual(float(comp[1]["vbmatrix_delay_ms"]), 0.00, places=2)

    def test_08_reverse_order_speaker_delay_compensation(self) -> None:
        slow_first = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=19.60, sample_rate=self.fs)
        fast_second = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=8.20, sample_rate=self.fs)
        rep = ap.measure_speaker_delay(
            primary_sig=slow_first,
            secondary_sig=fast_second,
            ref_sweep=self.ess.sweep,
            sample_rate=self.fs,
        )
        self.assertAlmostEqual(float(rep["relative_delay_ms"]), -11.40, delta=0.03)
        comp = rep["vbmatrix_compensation"]
        self.assertAlmostEqual(float(comp[0]["vbmatrix_delay_ms"]), 0.00, places=2)
        self.assertAlmostEqual(float(comp[1]["vbmatrix_delay_ms"]), 11.40, delta=0.04)

    def test_09_direct_gcc_phat_without_reference_sweep(self) -> None:
        spk_a = ap.simulate_room_channel(self.ess.sweep, delay_ms=4.10, sample_rate=self.fs, noise_dbfs=-52.0, seed=7)
        spk_b = ap.simulate_room_channel(self.ess.sweep, delay_ms=18.45, sample_rate=self.fs, noise_dbfs=-52.0, seed=8)
        rep = ap.measure_speaker_delay(primary_sig=spk_a, secondary_sig=spk_b, ref_sweep=None, sample_rate=self.fs)
        self.assertLess(abs(float(rep["relative_delay_ms"]) - 14.35), 0.05)

    def test_10_polarity_phase_inversion_detection(self) -> None:
        normal_spk = ap.simulate_room_channel(self.ess.sweep, delay_ms=5.00, sample_rate=self.fs, polarity=1, seed=11)
        inverted_spk = ap.simulate_room_channel(self.ess.sweep, delay_ms=17.25, sample_rate=self.fs, polarity=-1, seed=12)
        rep = ap.measure_speaker_delay(
            primary_sig=normal_spk,
            secondary_sig=inverted_spk,
            ref_sweep=self.ess.sweep,
            sample_rate=self.fs,
        )
        self.assertTrue(rep["any_polarity_inverted"])
        self.assertEqual(rep["relative_polarity"], "OUT_OF_PHASE_180")
        self.assertEqual(rep["channels"][1]["polarity"], -1)
        self.assertEqual(rep["channels"][1]["polarity_label"], "INVERTED")
        self.assertTrue(rep["vbmatrix_compensation"][1]["phase_invert_switch"])

    def test_11_tri_speaker_simultaneous_alignment(self) -> None:
        g1500 = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=3.40, sample_rate=self.fs)
        xm_l = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=21.80, sample_rate=self.fs)
        xm_r = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=22.15, sample_rate=self.fs)
        rep = ap.measure_speaker_delay(
            primary_sig=g1500,
            secondary_sig=xm_l,
            tertiary_sig=xm_r,
            ref_sweep=self.ess.sweep,
            sample_rate=self.fs,
        )
        comp = rep["vbmatrix_compensation"]
        self.assertEqual(len(comp), 3)
        self.assertAlmostEqual(float(comp[0]["vbmatrix_delay_ms"]), 18.75, delta=0.04)
        self.assertAlmostEqual(float(comp[1]["vbmatrix_delay_ms"]), 0.35, delta=0.04)
        self.assertAlmostEqual(float(comp[2]["vbmatrix_delay_ms"]), 0.00, places=2)

    def test_12_flat_room_zero_false_standing_waves(self) -> None:
        clean_delayed = ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=5.0, sample_rate=self.fs)
        room = ap.analyze_room_acoustics(recorded=clean_delayed, ref_sweep=self.ess.sweep, sample_rate=self.fs)
        self.assertEqual(room["standing_wave_count"], 0)
        self.assertLess(float(room["broadband_std_db"]), 0.30)

    def test_13_standing_wave_118hz_plus10db_and_peq_output(self) -> None:
        # 人工注入 118 Hz +10 dB 低频驻波 + 房间混响 + 底噪，校验精准检出与 PEQ 削峰参数输出
        rec_118 = ap.simulate_room_channel(
            self.ess.sweep,
            delay_ms=10.0,
            sample_rate=self.fs,
            standing_waves=[(118.0, 10.0, 6.0)],
            reverb_rt60_s=0.26,
            reverb_level_db=-15.0,
            noise_dbfs=-56.0,
            seed=118,
        )
        room = ap.analyze_room_acoustics(recorded=rec_118, ref_sweep=self.ess.sweep, sample_rate=self.fs)
        self.assertGreaterEqual(room["standing_wave_count"], 1)
        peaks = [m for m in room["standing_waves"] if m["type"] == "PEAK"]
        self.assertGreaterEqual(len(peaks), 1)
        sw = min(peaks, key=lambda m: abs(float(m["freq_hz"]) - 118.0))
        self.assertLess(abs(float(sw["freq_hz"]) - 118.0), 2.0)
        self.assertGreater(float(sw["modal_peak_deviation_db"]), 8.5)
        self.assertEqual(sw["filter_type"], "PK")
        self.assertLessEqual(float(sw["peq_gain_db"]), -8.0)
        self.assertGreaterEqual(float(sw["peq_gain_db"]), -11.5)
        self.assertTrue(3.5 <= float(sw["q_factor"]) <= 9.0)
        self.assertIn("ON PK Fc", sw["equalizer_apo_line"])
        self.assertLess(float(room["broadband_std_after_peq_db"]), float(room["broadband_std_db"]))

    def test_14_standing_wave_dip_safe_peq_cap(self) -> None:
        rec_dip = ap.apply_biquads_fft(
            ap.apply_fractional_delay_fft(self.ess.sweep, delay_ms=6.0, sample_rate=self.fs),
            [(86.0, -9.8, 5.0)],
            sample_rate=self.fs,
        )
        room = ap.analyze_room_acoustics(recorded=rec_dip, ref_sweep=self.ess.sweep, sample_rate=self.fs)
        dips = [m for m in room["standing_waves"] if m["type"] == "DIP"]
        self.assertEqual(len(dips), 1)
        self.assertLess(abs(float(dips[0]["freq_hz"]) - 86.0), 2.0)
        # 抵消谷安全补齐上限 <= +3.0 dB，防止功放过载削波
        self.assertGreaterEqual(float(dips[0]["peq_gain_db"]), 0.0)
        self.assertLessEqual(float(dips[0]["peq_gain_db"]), 3.0)

    def test_15_mic_clean_low_noise_excellent_grade(self) -> None:
        clean_mic = ap.simulate_mic_silence(
            duration_s=1.5, sample_rate=self.fs, noise_dbfs=-70.0, hum_50hz_dbfs=None, inject_clips=0
        )
        res = ap.analyze_mic_noise(clean_mic, sample_rate=self.fs)
        self.assertAlmostEqual(float(res["noise_rms_dbfs"]), -70.0, delta=1.0)
        self.assertFalse(res["hum_detected"])
        self.assertEqual(res["clipping_samples"], 0)
        self.assertEqual(res["rating"], "EXCELLENT")

    def test_16_mic_50hz_ac_hum_detection(self) -> None:
        hum50 = ap.simulate_mic_silence(
            duration_s=2.0, sample_rate=self.fs, noise_dbfs=-62.0, hum_50hz_dbfs=-48.0, hum_60hz_dbfs=None
        )
        res = ap.analyze_mic_noise(hum50, sample_rate=self.fs)
        self.assertTrue(res["hum_detected"])
        self.assertEqual(res["dominant_hum_hz"], 50)
        self.assertGreater(float(res["hum_50hz_ratio"]), 0.35)
        self.assertLess(float(res["hum_60hz_ratio"]), 0.05)

    def test_17_mic_60hz_ac_hum_disambiguation(self) -> None:
        hum60 = ap.simulate_mic_silence(
            duration_s=2.0, sample_rate=self.fs, noise_dbfs=-62.0, hum_50hz_dbfs=None, hum_60hz_dbfs=-48.0
        )
        res = ap.analyze_mic_noise(hum60, sample_rate=self.fs)
        self.assertTrue(res["hum_detected"])
        self.assertEqual(res["dominant_hum_hz"], 60)
        self.assertGreater(float(res["hum_60hz_ratio"]), 0.35)
        self.assertLess(float(res["hum_50hz_ratio"]), 0.05)

    def test_18_mic_clipping_distortion_exact_count(self) -> None:
        clipped_sig = ap.simulate_mic_silence(
            duration_s=1.0, sample_rate=self.fs, noise_dbfs=-55.0, hum_50hz_dbfs=None, inject_clips=17
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clipped24.wav"
            ap.write_wav(p, clipped_sig, sample_rate=self.fs, bits=24)
            w = ap.read_wav(p)
            res = ap.analyze_mic_noise(w.samples, sample_rate=w.sample_rate)
            self.assertEqual(res["clipping_samples"], 17)
            self.assertEqual(res["rating"], "POOR")

    def test_19_html_theme_no_black_no_cdn_no_setinterval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sim = ap.run_bench_sim(out_html=tdir / "demo.html", out_json=tdir / "demo.json")
            html_text = (tdir / "demo.html").read_text(encoding="utf-8")
            self.assertIn("#0f172a", html_text)
            self.assertIn("#162033", html_text)
            self.assertGreaterEqual(html_text.count("<svg"), 2)
            # 严禁纯黑底 (#000000 / #000 / rgb(0,0,0) / black)
            self.assertIsNone(re.search(r"#000(?:000)?\b", html_text, re.IGNORECASE))
            self.assertIsNone(re.search(r"rgba?\(\s*0\s*,\s*0\s*,\s*0", html_text, re.IGNORECASE))
            self.assertIsNone(re.search(r":\s*black\b", html_text, re.IGNORECASE))
            # 严禁外网 CDN / 外部 http(s) 链接
            self.assertNotIn("http://", html_text.lower())
            self.assertNotIn("https://", html_text.lower())
            # 严禁 setInterval 定时器轮询
            self.assertNotIn("setInterval", html_text)
            # 端到端仿真误差复核
            gt = sim["bundle"]["simulation_ground_truth"]
            self.assertLess(float(gt["delay_abs_error_ms"]), 0.05)

    def test_20_html_xss_escaping_dom_and_script(self) -> None:
        malicious = '</script><script>alert("XSS")</script><img src=x onerror="evil()">'
        fake_bundle = {
            "title": f"测试报告 {malicious}",
            "mode": malicious,
            "generated_at": malicious,
            "delay_analysis": {
                "relative_delay_ms": 12.3,
                "relative_polarity": "IN_PHASE",
                "any_polarity_inverted": False,
                "recommendation_zh": malicious,
                "channels": [{"label": malicious, "arrival_ms": 5.0, "polarity": 1}],
                "vbmatrix_compensation": [
                    {
                        "speaker": malicious,
                        "measured_arrival_ms": 5.0,
                        "vbmatrix_delay_ms": 0.0,
                        "vbmatrix_delay_samples": 0.0,
                        "phase_invert_switch": False,
                        "action_zh": malicious,
                    }
                ],
                "ir_waveform_preview": {
                    "window_start_ms": 0.0,
                    "window_end_ms": 20.0,
                    "series": [{"label": malicious, "arrival_ms": 5.0, "polarity": 1, "times_ms": [0.0, 5.0], "values": [0.0, 1.0]}],
                },
            },
            "room_analysis": {
                "standing_wave_count": 1,
                "broadband_std_db": 2.1,
                "broadband_std_after_peq_db": 0.8,
                "lf_baseline_db": 0.0,
                "threshold_db": 6.0,
                "lf_band_hz": [20.0, 300.0],
                "equalizer_apo_config": malicious,
                "standing_waves": [
                    {
                        "index": 1,
                        "type": "PEAK",
                        "freq_hz": 120.0,
                        "smoothed_1_6_oct_db": 8.0,
                        "deviation_1_6_oct_db": 8.0,
                        "modal_peak_deviation_db": 9.0,
                        "filter_type": malicious,
                        "peq_gain_db": -9.0,
                        "q_factor": 5.0,
                        "diagnosis_zh": malicious,
                    }
                ],
                "peq_recommendations": [{"freq_hz": 120.0, "peq_gain_db": -9.0, "q_factor": 5.0}],
                "fr_curve": {"freqs_hz": [20.0, 120.0, 20000.0], "magnitude_db": [0.0, 9.0, 0.0], "corrected_db": [0.0, 0.0, 0.0]},
            },
            "mic_analysis": {
                "noise_rms_dbfs": -60.0,
                "noise_rms_a_weighted_dbfs": -63.0,
                "dynamic_headroom_db": 60.0,
                "hum_50hz_pct": 1.2,
                "hum_60hz_pct": 0.4,
                "clipping_samples": 0,
                "total_samples": 48000,
                "rating_badge": malicious,
                "diagnostics_zh": [malicious],
            },
        }
        rendered = ap.render_html_report(fake_bundle)
        self.assertNotIn('<script>alert("XSS")</script>', rendered)
        self.assertNotIn("</script><script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn("&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt;", rendered)

    def test_21_path_sanitization_no_username_leak(self) -> None:
        fake_user = "test_alice"
        raw_user_path = "\\".join(("C:", "Users", fake_user, "AppData", "Local", "Temp", "mic_test.wav"))
        raw_ws_path = "\\".join(("C:", "Users", fake_user, "Documents", "demo-harness", "default-workspace", "tools", "acoustic-probe", "state", "demo.html"))
        s1 = ap.sanitize_path(raw_user_path)
        s2 = ap.sanitize_path(raw_ws_path)
        self.assertNotIn(fake_user, s1)
        self.assertTrue(s1.startswith("<USER_HOME>/"))
        self.assertNotIn(f"Users/{fake_user}", s2)
        self.assertTrue(s2.startswith("<WORKSPACE>/"))

    def test_22_cli_exit_codes_and_zero_audio_hardware_imports(self) -> None:
        # 静态 AST 审计：禁止导入任何外放或录音硬件模块
        src = (THIS_DIR / "acoustic_probe.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = {"winsound", "sounddevice", "pyaudio", "simpleaudio", "playsound", "soundcard", "miniaudio"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertTrue(imported.isdisjoint(forbidden), f"Forbidden audio I/O modules found: {imported & forbidden}")

        # CLI 退出码验证：正常 0、文件不存在 1、非法参数 2
        script = str(THIS_DIR / "acoustic_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            out_wav = str(Path(tmp) / "cli_sweep.wav")
            proc_ok = subprocess.run(
                [sys.executable, "-B", script, "gen-sweep", "--out", out_wav, "--duration", "0.2"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0)
            parsed = json.loads(proc_ok.stdout)
            self.assertTrue(parsed["ok"])
            self.assertFalse(parsed["audio_playback_invoked"])

            proc_missing = subprocess.run(
                [sys.executable, "-B", script, "analyze-mic", "--wav", str(Path(tmp) / "nonexistent.wav")],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_missing.returncode, 1)

            proc_bad_val = subprocess.run(
                [sys.executable, "-B", script, "gen-sweep", "--out", out_wav, "--amplitude", "2.5"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc_bad_val.returncode, 2)

    def test_23_security_malformed_wav_zero_or_huge_framerate_and_empty_frames(self) -> None:
        """[AP-CONF-01] 验证 framerate=0 (除零)、超高伪造采样率 (34GB FFT 炸弹)、0 帧与半帧截断 WAV 均被安全拦截。"""
        script = str(THIS_DIR / "acoustic_probe.py")

        def _make_raw_wav(sample_rate_u32: int, channels: int, bits: int, pcm_payload: bytes) -> bytes:
            byte_rate = (sample_rate_u32 * channels * (bits // 8)) & 0xFFFFFFFF
            block_align = channels * (bits // 8)
            fmt = b"fmt " + struct.pack("<IHHIIHH", 16, 1, channels, sample_rate_u32, byte_rate, block_align, bits)
            data = b"data" + struct.pack("<I", len(pcm_payload)) + pcm_payload
            riff = b"RIFF" + struct.pack("<I", 4 + len(fmt) + len(data)) + b"WAVE"
            return riff + fmt + data

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cases = [
                ("zero_fs.wav", _make_raw_wav(0, 1, 16, b"\x00\x00" * 64)),
                ("huge_fs_bomb.wav", _make_raw_wav(0x40000000, 1, 16, b"\x00\x00" * 4)),
                ("empty_frames.wav", _make_raw_wav(48000, 1, 16, b"")),
                ("misaligned_24bit.wav", _make_raw_wav(48000, 2, 24, b"\x01\x02\x03\x04\x05")),
            ]
            for fname, raw_bytes in cases:
                fpath = tdir / fname
                fpath.write_bytes(raw_bytes)
                with self.assertRaises(ValueError, msg=f"read_wav failed to reject {fname}"):
                    ap.read_wav(fpath)
                proc = subprocess.run(
                    [sys.executable, "-B", script, "analyze-mic", "--wav", str(fpath)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"Expected exit 2 for {fname}, got {proc.returncode}: {proc.stderr}")
                err_obj = json.loads(proc.stderr)
                self.assertFalse(err_obj["ok"])
                self.assertEqual(err_obj["error"], "invalid_input")

        # DSP 函数级直接防御校验 (0 Hz 与 NaN/Inf 输入)
        sig_ok = np.zeros(256, dtype=np.float64)
        sig_ok[10] = 0.5
        sig_nan = sig_ok.copy()
        sig_nan[5] = float("nan")
        with self.assertRaises(ValueError):
            ap.analyze_mic_noise(sig_ok, sample_rate=0)
        with self.assertRaises(ValueError):
            ap.analyze_mic_noise(sig_nan, sample_rate=48000)
        with self.assertRaises(ValueError):
            ap.deconvolve_ir(sig_ok, sig_ok, sample_rate=0)
        with self.assertRaises(ValueError):
            ap.gcc_phat_delay(sig_ok, sig_nan, sample_rate=48000)

    def test_24_security_refuses_inplace_source_overwrite_across_subcommands(self) -> None:
        """[AP-CONF-02] 验证各子命令均拒绝将 --out / --out-json / --out-html / --html 指向输入源文件。"""
        script = str(THIS_DIR / "acoustic_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            wav_p = tdir / "source_mic.wav"
            ap.write_wav(wav_p, self.ess.sweep[:2400], sample_rate=self.fs, bits=16)
            wav_sha = ap.sha256_file(wav_p)

            json_p = tdir / "source_bundle.json"
            json_p.write_text('{"mic_analysis": {"noise_rms_dbfs": -60.0, "noise_rms_a_weighted_dbfs": -62.0, "dynamic_headroom_db": 60.0, "hum_50hz_pct": 0.1, "hum_60hz_pct": 0.1, "clipping_samples": 0, "total_samples": 1000}}', encoding="utf-8")
            json_sha = ap.sha256_file(json_p)

            cmds = [
                ["analyze-mic", "--wav", str(wav_p), "--out-json", str(wav_p)],
                ["measure-delay", "--ref", str(wav_p), "--primary", str(wav_p), "--out-json", str(wav_p)],
                ["analyze-room", "--ir", str(wav_p), "--out-html", str(wav_p)],
                ["report", "--in-json", str(json_p), "--html", str(json_p)],
                ["gen-sweep", "--out", str(tdir / "same.wav"), "--out-inverse", str(tdir / "same.wav"), "--duration", "0.1"],
            ]
            for cmd_args in cmds:
                proc = subprocess.run(
                    [sys.executable, "-B", script, *cmd_args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"Expected exit 2 for {cmd_args}, got {proc.returncode}")

            self.assertEqual(ap.sha256_file(wav_p), wav_sha)
            self.assertEqual(ap.sha256_file(json_p), json_sha)

    def test_25_security_gen_sweep_bundle_respects_out_dir_without_cwd_leak(self) -> None:
        """[AP-CONF-02] 验证 gen-sweep --mode bundle --out-dir 严格写入目标目录且绝不误写当前工作目录。"""
        script = str(THIS_DIR / "acoustic_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cwd_sandbox = tdir / "cwd_sandbox"
            target_bundle = tdir / "explicit_bundle_out"
            cwd_sandbox.mkdir()

            proc = subprocess.run(
                [sys.executable, "-B", script, "gen-sweep", "--mode", "bundle", "--out-dir", str(target_bundle), "--duration", "0.1"],
                cwd=str(cwd_sandbox),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((target_bundle / "ess_manifest.json").is_file())
            self.assertTrue((target_bundle / "ess_ref_mono.wav").is_file())
            self.assertFalse((cwd_sandbox / "sweep_bundle").exists())

    def test_26_security_reparse_point_junction_blocked_read_and_write(self) -> None:
        """[AP-CONF-02] 验证 NTFS Junction / ReparsePoint 在 WAV 读写与 bundle 导出时均被拦截。"""
        script = str(THIS_DIR / "acoustic_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            outside = tdir / "outside_audio"
            outside.mkdir()
            ext_wav = outside / "secret.wav"
            ap.write_wav(ext_wav, np.zeros(480, dtype=np.float64), sample_rate=48000, bits=16)

            if os.name == "nt":
                junc = tdir / "audio_junc"
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)], capture_output=True, text=True)
                if mk.returncode == 0 and junc.exists():
                    try:
                        with self.assertRaises(ValueError):
                            ap.read_wav(junc / "secret.wav")
                        with self.assertRaises(ValueError):
                            ap.write_wav(junc / "injected.wav", np.zeros(128), sample_rate=48000, bits=16)
                        proc = subprocess.run(
                            [sys.executable, "-B", script, "gen-sweep", "--mode", "bundle", "--out-dir", str(junc), "--duration", "0.1"],
                            capture_output=True,
                            text=True,
                            encoding="utf-8",
                        )
                        self.assertEqual(proc.returncode, 2)
                        self.assertFalse((outside / "ess_manifest.json").exists())
                    finally:
                        os.rmdir(junc)

            fake_st = mock.MagicMock()
            fake_st.st_mode = 0o100644
            fake_st.st_file_attributes = ap.FILE_ATTRIBUTE_REPARSE_POINT
            with mock.patch("os.lstat", return_value=fake_st):
                self.assertTrue(ap.is_reparse_or_symlink(ext_wav))

    def test_27_security_nan_inf_json_rejected_and_script_json_rfc8259_valid(self) -> None:
        """[AP-CONF-03] 验证 report --in-json 拦截 NaN/Infinity，且内联 <script> JSON 严格满足 RFC 8259。"""
        script = str(THIS_DIR / "acoustic_probe.py")
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bad_json = tdir / "nan_input.json"
            out_html = tdir / "nan_out.html"
            bad_json.write_text(
                '{"room_analysis": {"lf_baseline_db": NaN, "fr_curve": {"freqs_hz": [20.0, 100.0], "magnitude_db": [NaN, Infinity]}}}',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, "-B", script, "report", "--in-json", str(bad_json), "--html", str(out_html)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertFalse(out_html.exists())

        # 即使通过 Python API 直接传入含 NaN/Inf 的字典，生成的 HTML 内嵌 JSON 也绝不出现非法 NaN/Infinity
        nan_bundle = {
            "title": "NaN Guard Test",
            "room_analysis": {
                "standing_wave_count": 0,
                "lf_baseline_db": float("nan"),
                "threshold_db": float("inf"),
                "lf_band_hz": [20.0, float("nan")],
                "fr_curve": {
                    "freqs_hz": [20.0, 100.0, 1000.0],
                    "magnitude_db": [0.0, float("nan"), float("inf")],
                    "corrected_db": [float("-inf"), 0.0, 0.0],
                },
            },
        }
        rendered = ap.render_html_report(nan_bundle)
        m = re.search(r'<script id="acoustic-hover-data" type="application/json">(.*?)</script>', rendered, re.DOTALL)
        self.assertIsNotNone(m)
        strict_parsed = json.loads(
            m.group(1),
            parse_constant=lambda c: (_ for _ in ()).throw(AssertionError(f"Invalid RFC 8259 token: {c}")),
        )
        self.assertEqual(strict_parsed["mags"], [0.0, 0.0, 0.0])
        self.assertNotIn('="nan"', rendered.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
