# -*- coding: utf-8 -*-
"""极氪签到（MoviePilot V3 插件）单元测试。

运行（无需 MoviePilot 宿主，桩在 tools/stub_host.py）：
  python3 -m unittest discover -s tests/v3/zeekrcheckin -v
  # 或在有 pytest 的环境里： python3 -m pytest tests/v3/zeekrcheckin

覆盖：Token 清洗 / JWT 解析 / 签名与编码（与手机端脚本一致性回归）/ cron 与配置解析 /
定时服务注册 / 主流程顺序 / 领取循环两种模式 / 无 Token 与 Token 过期的失败路径。
外部网络全部由脚本化的假 `_request` 顶替，不依赖公网。
"""

import base64
import json
import pathlib
import sys
import time
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from stub_host import load_plugin  # noqa: E402

plugin = load_plugin("zeekrcheckin_tests")


def make_jwt(account_id="2007123456789012", device_id="DEV-ABC-123", days=90):
    """造一个结构与极氪 Token 一致的 JWT（只用于本地测试）。"""

    def seg(obj):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    sub = json.dumps(
        {
            "accountInfoDTO": {"accountId": account_id},
            "accountLoginInfoDTO": {"lastLoginDeviceId": device_id},
        },
        ensure_ascii=False,
    )
    payload = {"sub": sub, "exp": int(time.time()) + days * 86400}
    return "Bearer " + seg({"alg": "none"}) + "." + seg(payload) + "." + seg({"sig": "x"})


class FakeTime:
    """虚拟时钟：让脚本里的 sleep 瞬间通过，同时让 elapsed 计算仍然正确。"""

    def __init__(self):
        self._t = time.time()  # 从真实时间起步：Token 过期天数等计算仍按真实时间

    def time(self):
        return self._t

    def sleep(self, seconds):
        self._t += float(seconds)


CLOCK = FakeTime()


class RecordingClock(FakeTime):
    """记录每次 sleep 的秒数（验证「复查间隔按秒」这类单位问题）。"""

    def __init__(self):
        super().__init__()
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(float(seconds))
        super().sleep(seconds)


class FakePlugin(plugin.ZeekrCheckin):
    """把网络层换成脚本化响应，并屏蔽真实 sleep。"""

    def __init__(self, responses=None):
        super().__init__()
        self.calls = []
        self.responses = responses or {}
        self.fake_time = CLOCK
        plugin.time = CLOCK  # 模块级虚拟时钟：脚本里的 sleep 立即通过，elapsed 仍然正确

    # 记录调用并返回预设响应
    def _request(self, ctx, path, method="GET", body=None):
        self.calls.append((method, path, body))
        key = path.split("?")[0]
        for pattern, response in self.responses.items():
            if key.startswith(pattern):
                if callable(response):
                    return response(path, body, len([c for c in self.calls if c[1].split("?")[0].startswith(pattern)]))
                return response
        return {"code": "000000", "data": {}}

    def _fetch_app_version(self):
        return "4.9.33"

    def paths(self):
        return [c[1].split("?")[0] for c in self.calls]


class TokenTest(unittest.TestCase):
    """Token 清洗与解析。"""

    def test_quotes_and_spaces(self):
        jwt = make_jwt()[:7] + make_jwt()[7:]
        raw = '  "Bearer ' + make_jwt().replace("Bearer ", "") + '"  '
        self.assertEqual(plugin.clean_token(raw), make_jwt())

    def test_bare_jwt_gets_bearer(self):
        self.assertEqual(plugin.clean_token(make_jwt().replace("Bearer ", "")), make_jwt())

    def test_zero_width_and_newlines(self):
        raw = "Bearer\n" + make_jwt().replace("Bearer ", "") + "\u200b"
        self.assertEqual(plugin.clean_token(raw), make_jwt())

    def test_placeholder_is_empty(self):
        for raw in ("", None, "${TOKEN}", "<粘贴你的Token>", "Bearer 123"):
            self.assertEqual(plugin.clean_token(raw), "", f"{raw!r} 应被判为没有 Token")

    def test_from_store_json(self):
        raw = json.dumps({"authorization": make_jwt()})
        self.assertEqual(plugin.token_from_store(raw), make_jwt())

    def test_from_store_query(self):
        self.assertEqual(plugin.token_from_store("authorization=" + make_jwt()), make_jwt())

    def test_parse_token(self):
        info = plugin.parse_token(make_jwt(account_id="2007123456789012", device_id="DEV-1", days=30))
        self.assertEqual(info["accountId"], "2007123456789012")
        self.assertEqual(info["deviceId"], "DEV-1")
        self.assertTrue(29 <= info["daysLeft"] <= 30)

    def test_parse_broken_token(self):
        info = plugin.parse_token("Bearer not-a-jwt")
        self.assertEqual(info["deviceId"], "")
        self.assertEqual(info["daysLeft"], 999)


class CodecTest(unittest.TestCase):
    """编码与签名（与手机端脚本的对照值来自 tools/parity_check.py 的 JS 侧）。"""

    def test_step_secret_matches_phone_capture(self):
        # Extracted field after decoding the HAR storage envelope, no credentials.
        self.assertEqual(
            plugin.encode_step_secret(6994),
            "Vm10amVHUXlUbkpPVmxwUFZsZFNVVll3YUVOWlZscHhWRzAxYTJSNk1Eaz0=",
        )

    def test_step_secret_matches_js(self):
        self.assertEqual(
            plugin.encode_step_secret(12345),
            "Vm10YVlWVXhUblJXYmtwUFZsWmFXRmxzV25kalZsSllaRWRHYkdKSVFrZFZiRkp6VlZaV1ZVMUVhejA9",
        )
        self.assertEqual(
            plugin.encode_step_secret(8000),
            "Vm10U1ExVXhSblJWV0dST1ZsZFNVVll3YUVOWlZscHhWRzAxYTJSNk1Eaz0=",
        )

    def test_b64e_utf8(self):
        self.assertEqual(plugin.b64e("hello 极氪"), "aGVsbG8g5p6B5rCq")

    def test_sign_is_40_hex_and_deterministic(self):
        first = plugin.sign_params(1700000000000, "AbC123xyz")
        second = plugin.sign_params(1700000000000, "AbC123xyz")
        self.assertEqual(first, second)
        self.assertEqual(len(first["sign"]), 40)
        self.assertTrue(all(c in "0123456789abcdef" for c in first["sign"]))
        other = plugin.sign_params(1700000000001, "AbC123xyz")
        self.assertNotEqual(first["sign"], other["sign"])


class StepCountsTest(unittest.TestCase):
    """步数配置只在单次运行中解析一次，不请求真实接口。"""

    def test_empty_and_random_use_default_inclusive_range(self):
        self.assertTrue(callable(getattr(plugin, "resolve_step_counts", None)), "missing step resolver")
        for value in ("", None, "random", " RANDOM "):
            for endpoint in (10000, 20000):
                with self.subTest(value=value, endpoint=endpoint):
                    with patch.object(plugin.random, "randint", return_value=endpoint) as draw:
                        self.assertEqual(plugin.resolve_step_counts(value), endpoint)
                        draw.assert_called_once_with(10000, 20000)
        with patch.object(plugin.random, "randint", return_value=12345) as draw:
            self.assertEqual(plugin.resolve_step_counts(), 12345)
            draw.assert_called_once_with(10000, 20000)


    def test_configured_counts_and_invalid_fallback(self):
        fixed = [("10000", 10000), (12345, 12345), (" 00042 ", 42),
                 ("9007199254740991", 9007199254740991)]
        disabled = [(value, 0) for value in ("off", " OFF ", "0", 0, "no", "false", False)]
        for value, expected in fixed + disabled:
            with self.subTest(value=value):
                with patch.object(plugin.random, "randint") as draw:
                    self.assertEqual(plugin.resolve_step_counts(value), expected)
                    draw.assert_not_called()
        ranges = [("10000-20000", 10000, 20000), (" 12000 - 15000 ", 12000, 15000),
                  ("10000-10000", 10000, 10000), ("1-9007199254740991", 1, 9007199254740991)]
        for value, low, high in ranges:
            with self.subTest(value=value):
                with patch.object(plugin.random, "randint", return_value=high) as draw:
                    self.assertEqual(plugin.resolve_step_counts(value), high)
                    draw.assert_called_once_with(low, high)
        for value in ("invalid", "20000-10000", "0-20000", "-1", "10000.5", "1e4",
                      "10000-20000-extra", "9007199254740992", 9007199254740992,
                      "1-9007199254740992", "9007199254740992-9007199254740993", "١٢٣٤٥"):
            with self.subTest(value=value):
                with patch.object(plugin.random, "randint", return_value=13579) as draw:
                    self.assertEqual(plugin.resolve_step_counts(value), 13579)
                    draw.assert_called_once_with(10000, 20000)


class ConfigTest(unittest.TestCase):
    """配置解析与定时服务注册。"""

    def setUp(self):
        self.p = FakePlugin()

    def test_steps_defaults_and_saved_fixed_config(self):
        self.assertEqual(plugin.ZeekrCheckin._steps, "10000-20000")
        self.p.init_plugin({})
        self.assertEqual(self.p._steps, "10000-20000")
        form, defaults = self.p.get_form()
        self.assertEqual(defaults["steps"], "10000-20000")
        fields = [item["props"] for row in form[0]["content"]
                  for col in row.get("content", []) for item in col.get("content", [])
                  if item.get("props", {}).get("model") == "steps"]
        self.assertEqual(len(fields), 1)
        self.assertIn("10000-20000", fields[0]["hint"])
        self.assertIn("off", fields[0]["hint"])
        for value in ("10000", 10000, "", 0, False):
            self.p.init_plugin({"steps": value})
            self.assertEqual(self.p._steps, str(value).strip())

    def test_parse_cron_entries(self):
        entries = plugin.parse_cron_entries("1 0 * * * 凌晨场\n30 21 * * * 晚间场\n坏行\n10 8 * * *;20 9 * * *")
        self.assertEqual(
            entries,
            [("1 0 * * *", "凌晨场"), ("30 21 * * *", "晚间场"), ("10 8 * * *", ""), ("20 9 * * *", "")],
        )

    def test_init_reads_config(self):
        self.p.init_plugin(
            {
                "enabled": True,
                "token": make_jwt(),
                "cron_sign": "1 0 * * * 凌晨场",
                "cron_claim": "",
                "steps": "off",
                "poll": True,
                "notify": False,
            }
        )
        self.assertTrue(self.p.get_state())
        self.assertEqual(len(self.p._tokens), 1)
        self.assertTrue(self.p._poll)
        self.assertFalse(self.p._notify)
        self.assertEqual(self.p._steps, "off")

    def test_disabled_has_no_service(self):
        self.p.init_plugin({"enabled": False, "cron_sign": "1 0 * * *"})
        self.assertEqual(self.p.get_service(), [])

    def test_services_from_config(self):
        self.p.init_plugin(
            {
                "enabled": True,
                "cron_sign": "1 0 * * * 凌晨场\n30 21 * * * 晚间场",
                "cron_claim": "10 0 * * * 凌晨补领",
            }
        )
        services = self.p.get_service()
        self.assertEqual([s["id"] for s in services], ["ZeekrCheckin.all.1", "ZeekrCheckin.all.2", "ZeekrCheckin.claim.1"])
        self.assertEqual(services[0]["name"], "极氪签到·凌晨场")
        self.assertEqual(services[2]["kwargs"], {"mode": "claim", "tag": "凌晨补领"})
        self.assertEqual(services[0]["trigger"].expression, "1 0 * * *")

    def test_bad_cron_skipped(self):
        self.p.init_plugin({"enabled": True, "cron_sign": "0 1 * *\n1 0 * * *"})
        services = self.p.get_service()
        self.assertEqual(len(services), 1)

    def test_form_and_api_shape(self):
        form, defaults = self.p.get_form()
        self.assertEqual(form[0]["component"], "VForm")
        self.assertIn("token", defaults)
        self.assertIn("cron_sign", defaults)
        self.assertEqual(defaults["enabled"], False)
        api = self.p.get_api()
        self.assertEqual(api[0]["path"], "/run")
        self.assertEqual(api[0]["auth"], "apikey")
        self.assertEqual(self.p.get_command(), [])


class FlowTest(unittest.TestCase):
    """主流程：请求顺序、领取、失败路径。"""

    def build(self, extra=None, **config):
        responses = {
            plugin.ZEEKR_API["signIn"]: {"code": "000000", "data": {"signInZgreenInfo": [{"taskName": "每日签到"}]}},
            plugin.ZEEKR_API["walkData"]: {"code": "000000"},
            plugin.ZEEKR_API["taskMsg"]: {
                "code": "000000",
                "data": {
                    "taskReachMsgList": [
                        {"name": plugin.TASK_ARTICLE, "doc": {"path": "/x?acticleId=A1"}},
                        {"name": plugin.TASK_PRAISE, "taskTakeDTO": {"currentComplete": 1, "maxCompleteLimit": 1}},
                        {"name": plugin.TASK_WALK, "taskTakeDTO": {"currentComplete": 1, "maxCompleteLimit": 1}},
                    ]
                },
            },
            plugin.ZEEKR_API["articleDetail"]: {"code": "000000", "data": {"title": "文章A"}},
            plugin.ZEEKR_API["uncollected"]: {
                "code": "000000",
                "data": {
                    "uncollectedVal": [
                        {"id": "W1", "valDefineCode": plugin.VAL_WALK, "val": 20},
                        {"id": "I1", "valDefineCode": plugin.VAL_INTEGRAL, "val": 5},
                        {
                            "id": "D1",
                            "valDefineCode": plugin.VAL_DEBRIS,
                            "eventCode": "E1",
                            "sourceId": "S1",
                            "invoice": {"materialSnapshot": {"name": "停车券"}},
                        },
                    ]
                },
            },
            plugin.ZEEKR_API["claimWalk"]: {"code": "000000"},
            plugin.ZEEKR_API["claimIntegral"]: {"code": "000000"},
            plugin.ZEEKR_API["claimDebris"]: {
                "code": "000000",
                "data": [{"success": True, "invoice": {"materialSnapshot": {"name": "停车券", "medalTemplateSnapshot": {"name": "金"}}}}],
            },
        }
        if extra:
            responses.update(extra)
        p = FakePlugin(responses)
        p.init_plugin({"enabled": True, "token": make_jwt(), "appver": "4.9.33", "verbose": True, "walk_threshold": "0", **config})
        return p

    def test_full_flow_order_and_result(self):
        p = self.build()
        out = p.run_checkin(mode="all", tag="凌晨场")
        self.assertTrue(out["ok"])
        paths = p.paths()
        self.assertEqual(paths[0], plugin.ZEEKR_API["signIn"])
        self.assertIn(plugin.ZEEKR_API["walkData"], paths)
        self.assertIn(plugin.ZEEKR_API["articleDetail"], paths)
        self.assertIn(plugin.ZEEKR_API["claimWalk"], paths)
        self.assertIn(plugin.ZEEKR_API["claimIntegral"], paths)
        self.assertIn(plugin.ZEEKR_API["claimDebris"], paths)
        # 能量球要排在极值、碎片之前（能量球入账会再生碎片）
        self.assertLess(paths.index(plugin.ZEEKR_API["claimWalk"]), paths.index(plugin.ZEEKR_API["claimIntegral"]))
        self.assertLess(paths.index(plugin.ZEEKR_API["claimIntegral"]), paths.index(plugin.ZEEKR_API["claimDebris"]))
        text = "\n".join(out["lines"])
        self.assertIn("✅ 签到成功", text)
        self.assertIn("🚶 步数上报成功", text)
        self.assertIn("📖 阅读文章成功", text)
        self.assertIn("本周已完成，跳过", text)
        self.assertIn("♻️ 能量球已领: +20", text)
        self.assertIn("🏆 极值已领: +5", text)
        self.assertIn("🧩 碎片奖励: 停车券(金)", text)
        self.assertIn("🏁 本次领取: 碎片 1 个, 七日奖励 0 个, 能量球 +20, 极值 +5", text)
        # 通知 + 存档
        self.assertEqual(len(p.messages), 1)
        self.assertIn("✅ 极氪签到", p.messages[0]["title"])
        self.assertIn("（凌晨场）", p.messages[0]["title"])
        self.assertTrue(p.get_data("last_result")["ok"])
        self.assertEqual(p.get_data("last_result")["mode"], "all")

    def test_claim_mode_skips_sign_in(self):
        p = self.build()
        out = p.run_checkin(mode="claim", tag="补领")
        self.assertTrue(out["ok"])
        self.assertNotIn(plugin.ZEEKR_API["signIn"], p.paths())
        self.assertNotIn(plugin.ZEEKR_API["walkData"], p.paths())
        self.assertIn(plugin.ZEEKR_API["claimDebris"], p.paths())

    def test_seven_day_lottery_uses_apply_v2(self):
        lottery = {
            "id": "L7",
            "valDefineCode": plugin.VAL_DEBRIS,
            "sceneCode": plugin.SCENE_SEVEN_DAY_LOTTERY,
            "sceneRemark": "七日连签抽奖球",
            "sourceId": "ZGREEN_7D_LOTTERY_2026-09-25",
            "eventCode": "",
        }
        p = self.build(extra={
            plugin.ZEEKR_API["uncollected"]: {"code": "000000", "data": {"uncollectedVal": [lottery]}},
            plugin.ZEEKR_API["claimSevenDayLottery"]: {
                "code": "000000",
                "data": {
                    "success": True,
                    "invoice": {"materialSnapshot": {"name": "锦鲤泡泡"}},
                },
            },
        })
        out = p.run_checkin(mode="claim", tag="补领")
        paths = p.paths()
        self.assertIn(plugin.ZEEKR_API["claimSevenDayLottery"], paths)
        self.assertNotIn(plugin.ZEEKR_API["claimDebris"], paths)
        body = p.calls[-1][2]
        self.assertEqual(body["record"], plugin.RECORD_SEVEN_DAY_LOTTERY)
        self.assertEqual(body["fixedZgreenAssetId"], "L7")
        self.assertEqual(body["optional"], {"mappingMsg": True})
        text = "\n".join(out["lines"])
        self.assertIn("🎁 七日连签奖励已领: 锦鲤泡泡", text)
        self.assertIn("🏁 本次领取: 碎片 0 个, 七日奖励 1 个", text)

    def test_steps_off_skips_walk(self):
        p = self.build(steps="off")
        p.run_checkin(mode="all", tag="")
        self.assertNotIn(plugin.ZEEKR_API["walkData"], p.paths())

    def test_step_range_resolved_once_and_reused_on_retry(self):
        p = self.build(steps="10000-20000", extra={
            plugin.ZEEKR_API["taskMsg"]: {"code": "000000", "data": {"taskReachMsgList": [
                {"name": plugin.TASK_WALK, "taskTakeDTO": {"currentComplete": 0, "maxCompleteLimit": 1}}
            ]}}
        })
        with patch.object(plugin, "resolve_step_counts", side_effect=[12345, 19999]) as resolve:
            out = p.run_checkin(mode="all")
            self.assertTrue(out["ok"])
            resolve.assert_called_once_with("10000-20000")
        bodies = [body for _, path, body in p.calls if path == plugin.ZEEKR_API["walkData"]]
        self.assertEqual(len(bodies), 2)
        self.assertEqual([body["stepCounts"] for body in bodies], [12345, 12345])
        self.assertEqual([body["stepCountsSecret"] for body in bodies],
                         [plugin.encode_step_secret(12345)] * 2)

    def test_step_config_reaches_walk_payload(self):
        for value, expected in (("random", 13579), ("12000 - 15000", 13579), ("10000", 10000),
                                (0, 0), (False, 0), ("no", 0), ("false", 0)):
            with self.subTest(value=value):
                p = self.build(steps=value)
                with patch.object(plugin.random, "randint", return_value=13579):
                    p.run_checkin(mode="all")
                bodies = [body for _, path, body in p.calls if path == plugin.ZEEKR_API["walkData"]]
                self.assertEqual([body["stepCounts"] for body in bodies], [expected] if expected else [])

    def test_walk_not_done_triggers_rescan(self):
        """「步行3000步」未达标时补报步数并重新扫描。"""
        seq = {"n": 0}

        def task_msg(path, body, count):
            seq["n"] = count
            done = 1 if count >= 3 else 0
            return {
                "code": "000000",
                "data": {
                    "taskReachMsgList": [
                        {"name": plugin.TASK_WALK, "taskTakeDTO": {"currentComplete": done, "maxCompleteLimit": 1}},
                    ]
                },
            }

        def uncollected(path, body, count):
            if count == 1:
                return {
                    "code": "000000",
                    "data": {
                        "uncollectedVal": [
                            {"id": "D9", "valDefineCode": plugin.VAL_DEBRIS, "eventCode": "E9", "sourceId": "S9"}
                        ]
                    },
                }
            return {"code": "000000", "data": {"uncollectedVal": []}}

        p = self.build(extra={
            plugin.ZEEKR_API["taskMsg"]: task_msg,
            plugin.ZEEKR_API["uncollected"]: uncollected,
            plugin.ZEEKR_API["claimDebris"]: {"code": "000000", "data": [{"success": True}]},
        })
        out = p.run_checkin(mode="all", tag="")
        text = "\n".join(out["lines"])
        self.assertIn("🔁 「步行3000步」仍未达标：补报步数后重新扫描", text)
        self.assertEqual(p.paths().count(plugin.ZEEKR_API["signIn"]), 1)
        self.assertGreaterEqual(p.paths().count(plugin.ZEEKR_API["walkData"]), 2)

    def test_poll_mode_polls_until_settled(self):
        """poll=1：连续为空且距上次领取已过 settle 秒后，复查确认结束（轮数 > 1）。"""
        p = self.build(poll=True, waits="1,1,1", settle=1, max=60)
        out = p.run_checkin(mode="claim", tag="轮询")
        text = "\n".join(out["lines"])
        self.assertIn("复查确认", text)
        self.assertIn("轮 /", text)

    def test_wait_intervals_are_seconds_not_ms(self):
        """复查间隔按秒计（默认 45/60/75），不能把毫秒直接丢给 sleep。"""
        clock = RecordingClock()
        p = self.build(poll=True, waits="45,60,75", settle=0, max=600)
        plugin.time = clock
        p.run_checkin(mode="claim", tag="单位")
        over_long = [s for s in clock.sleeps if s >= 100]
        self.assertEqual(over_long, [], f"出现了过长的 sleep：{over_long}")
        self.assertIn(45.0, clock.sleeps)
        # 复查间隔只会取配置的值（45/60/75），且都是「秒」而不是「毫秒」
        long_sleeps = [s for s in clock.sleeps if s > 5]
        self.assertTrue(set(long_sleeps) <= {45.0, 60.0, 75.0}, long_sleeps)

    def test_page_shows_state_and_last_result(self):
        """详情页：没跑过给提示，跑过给结果。"""
        p = self.build()
        blocks = p.get_page()
        self.assertEqual(len(blocks), 2)
        self.assertEqual(blocks[0]["component"], "VAlert")
        self.assertIn("Token 过期", blocks[0]["props"]["text"])
        self.assertEqual(blocks[1]["props"]["type"], "warning")
        p.run_checkin(mode="claim", tag="页面")
        blocks = p.get_page()
        self.assertEqual(blocks[1]["props"]["type"], "success")
        self.assertIn("🏁 本次领取", blocks[1]["props"]["text"])

    def test_page_without_token(self):
        """没配 Token 时详情页要直说。"""
        p = FakePlugin()
        p.init_plugin({"enabled": True})
        text = p.get_page()[0]["props"]["text"]
        self.assertIn("还没有配置 Token", text)

    def test_sign_in_failure_aborts(self):
        p = self.build(extra={plugin.ZEEKR_API["signIn"]: {"code": "9999", "msg": "登录已失效"}})
        out = p.run_checkin(mode="all", tag="")
        self.assertFalse(out["ok"])
        self.assertIn("❌ 签到失败: 登录已失效", "\n".join(out["lines"]))
        self.assertNotIn(plugin.ZEEKR_API["claimDebris"], p.paths())
        self.assertIn("❌ 极氪签到失败", p.messages[0]["title"])

    def test_missing_token(self):
        p = FakePlugin()
        p.init_plugin({"enabled": True, "token": "${TOKEN}"})
        out = p.run_checkin(mode="all", tag="")
        self.assertFalse(out["ok"])
        self.assertIn("缺少 Token", "\n".join(out["lines"]))
        self.assertEqual(p.calls, [])

    def test_expired_token(self):
        p = self.build()
        p.init_plugin({"enabled": True, "token": make_jwt(days=-1), "appver": "4.9.33"})
        out = p.run_checkin(mode="all", tag="")
        self.assertFalse(out["ok"])
        self.assertIn("Token 已过期", "\n".join(out["lines"]))

    def test_multi_account(self):
        p = self.build()
        p.init_plugin(
            {
                "enabled": True,
                "token": make_jwt(device_id="D1") + "\n" + make_jwt(device_id="D2"),
                "appver": "4.9.33",
            }
        )
        out = p.run_checkin(mode="claim", tag="双号")
        self.assertTrue(out["ok"])
        self.assertIn("—— 账号 1 ——", "\n".join(out["lines"]))
        self.assertIn("—— 账号 2 ——", "\n".join(out["lines"]))
        self.assertEqual(p.paths().count(plugin.ZEEKR_API["signIn"]), 0)

    def test_no_overlapping_run(self):
        p = self.build()
        p._lock.acquire()
        try:
            out = p.run_checkin(mode="all", tag="")
            self.assertFalse(out["ok"])
            self.assertIn("上一次还在跑", "\n".join(out["lines"]))
        finally:
            p._lock.release()

    def test_api_run_requires_enabled(self):
        p = self.build()
        result = p.api_run(mode="claim")
        self.assertIn("已触发", result["message"])
        p.stop_service()
        self.assertFalse(p.api_run(mode="claim")["success"])

    def test_headers(self):
        p = self.build(device_id="PHONE-DEVICE-1")
        ctx = {"token": make_jwt(), "deviceId": "PHONE-DEVICE-1", "appVersion": "4.9.33"}
        headers = p._headers(ctx)
        self.assertEqual(headers["Authorization"], ctx["token"])
        self.assertEqual(headers["device_id"], "PHONE-DEVICE-1")
        self.assertEqual(headers["app_code"], "toc_h5_green_zeekrapp")
        self.assertEqual(headers["platform_h5"], "IOS")
        self.assertEqual(len(headers["x_ca_sign"]), 40)
        self.assertTrue(headers["User-Agent"].endswith("zeekr_iOS_v4.9.33"))

    def test_http_failure_is_contained(self):
        """接口异常不能把异常抛给宿主调度器。"""

        def boom(path, body, count):
            raise RuntimeError("connection reset")

        p = self.build(extra={plugin.ZEEKR_API["uncollected"]: boom})
        with self.assertRaises(RuntimeError):
            p._request(None, plugin.ZEEKR_API["uncollected"])  # 假实现自己抛，验证测试装置本身
        # 真的 _request 遇到网络错误返回字典而不是抛异常
        real = plugin.ZeekrCheckin()
        real.init_plugin({"enabled": True})
        ctx = {"token": make_jwt(), "deviceId": "D", "appVersion": "4.9.33"}
        with patch.object(plugin.urllib.request, "urlopen", side_effect=OSError("offline test")) as request:
            result = real._request(ctx, "/not-exist-please-404", "GET")
        request.assert_called_once()
        self.assertEqual(result["code"], "NETWORK_ERROR")


class RunNowTest(unittest.TestCase):
    """「立即运行一次」开关：保存配置跑一次、自动复位、不重复触发。"""

    def setUp(self):
        self.p = FakePlugin(
            {
                plugin.ZEEKR_API["signIn"]: {"code": "000000", "data": {}},
                plugin.ZEEKR_API["walkData"]: {"code": "000000"},
                plugin.ZEEKR_API["taskMsg"]: {"code": "000000", "data": {"taskReachMsgList": []}},
                plugin.ZEEKR_API["uncollected"]: {"code": "000000", "data": {"uncollectedVal": []}},
            }
        )

    def config(self, **extra):
        base = {"enabled": True, "token": make_jwt(), "appver": "4.9.33", "run_now": True}
        base.update(extra)
        return base

    def test_run_now_triggers_once_and_resets_switch(self):
        self.p.init_plugin(self.config())
        self.assertIsNotNone(self.p._thread)
        self.p._thread.join(timeout=15)
        self.assertFalse(self.p._thread.is_alive())
        # 跑了一次：有通知、有存档、真的请求了签到接口
        self.assertEqual(len(self.p.messages), 1)
        self.assertIn("（手动）", self.p.messages[0]["title"])
        self.assertIn(plugin.ZEEKR_API["signIn"], self.p.paths())
        self.assertEqual(self.p.get_data("last_result")["mode"], "all")
        # 开关已落回 off（存进配置，MP 重载不会再跑一次）
        self.assertFalse(self.p.get_config()["run_now"])
        self.assertFalse(self.p._run_now)

    def test_run_now_off_does_nothing(self):
        self.p.init_plugin(self.config(run_now=False))
        self.assertIsNone(self.p._thread)
        self.assertEqual(self.p.calls, [])
        self.assertEqual(self.p.messages, [])

    def test_run_now_skipped_when_already_running(self):
        self.p._running = True
        self.p.init_plugin(self.config())
        self.assertIsNone(self.p._thread)
        self.assertEqual(self.p.calls, [])
        # 跳过时要明确告诉用户（不然点了开关没反应会以为是坏的）
        self.assertEqual(len(self.p.messages), 1)
        self.assertIn("未执行", self.p.messages[0]["title"])

    def test_form_default_has_run_now(self):
        form, defaults = self.p.get_form()
        self.assertIn("run_now", defaults)
        self.assertFalse(defaults["run_now"])
        switches = [
            item["props"]["model"]
            for row in form[0]["content"][0]["content"]
            for item in row["content"]
        ]
        self.assertIn("run_now", switches)


class ClaimRetryTest(unittest.TestCase):
    """领取失败必须「真的重试 + 如实上报」（2026-09-21 事故回归）。

    事故：批量领取里有 1 个失败时旧版只打了一句「逐个重试」的日志、实际没重试，
    失败原因还被丢掉；`_claim_all` 又在领取**之前**就把 id 记成已领 —— 于是日志写
    「可取皆已领完」，App 里碎片还在，用户只能手动领。
    """

    def build(self, claim_debris=None, uncollected=None, **config):
        responses = {
            plugin.ZEEKR_API["signIn"]: {"code": "000000", "data": {}},
            plugin.ZEEKR_API["walkData"]: {"code": "000000"},
            plugin.ZEEKR_API["taskMsg"]: {"code": "000000", "data": {"taskReachMsgList": []}},
            plugin.ZEEKR_API["uncollected"]: uncollected
            or {
                "code": "000000",
                "data": {
                    "uncollectedVal": [
                        {
                            "id": "D1",
                            "valDefineCode": plugin.VAL_DEBRIS,
                            "eventCode": "E1",
                            "sourceId": "步行3000步",
                        }
                    ]
                },
            },
        }
        if claim_debris is not None:
            responses[plugin.ZEEKR_API["claimDebris"]] = claim_debris
        p = FakePlugin(responses)
        p.init_plugin({"enabled": True, "token": make_jwt(), "appver": "4.9.33", "verbose": True, "walk_threshold": "0", **config})
        return p

    def test_fail_reason_reads_server_message(self):
        self.assertEqual(plugin.fail_reason({"success": False, "msg": "奖励尚未生成"}), "奖励尚未生成")
        self.assertEqual(plugin.fail_reason({"message": "系统繁忙"}), "系统繁忙")
        self.assertEqual(plugin.fail_reason({"code": "400001"}), "400001")
        self.assertEqual(plugin.fail_reason(None, "兜底"), "兜底")

    def test_batch_partial_failure_really_retries_one_by_one(self):
        """批量失败 → 逐个重试，并且这次真的发起了第二次请求。"""
        sizes = []

        def claim_debris(path, body, count):
            cmds = (body or {}).get("applyCmdList") or []
            sizes.append(len(cmds))
            if len(sizes) == 1:  # 第一次批量：服务端说这一条失败
                return {"code": "000000", "data": [{"success": False, "msg": "奖励尚未生成"}]}
            return {
                "code": "000000",
                "data": [{"success": True, "invoice": {"materialSnapshot": {"name": "藏羚羊"}}}],
            }

        p = self.build(claim_debris=claim_debris)
        out = p.run_checkin(mode="claim", tag="早间补领")
        text = "\n".join(out["lines"])
        self.assertEqual(sizes, [1, 1], "批量失败后必须真的再发一次单个领取请求")
        self.assertIn("改为逐个重试", text)
        self.assertIn("🧩 碎片奖励: 藏羚羊", text)
        self.assertIn("🎉 全部完成！", text)
        self.assertNotIn("未领净", text)

    def test_mismatched_batch_results_are_not_claimed(self):
        """返回条数不符时，不能按索引推测哪项已领取，也不立即重放未知结果。"""
        two = {"code": "000000", "data": {"uncollectedVal": [
            {"id": "D1", "valDefineCode": plugin.VAL_DEBRIS, "eventCode": "E1", "sourceId": "步行"},
            {"id": "D2", "valDefineCode": plugin.VAL_DEBRIS, "eventCode": "E2", "sourceId": "阅读"},
        ]}}
        for payload in ([], [{"success": True}], [{"success": True}] * 3):
            with self.subTest(payload=payload):
                p = self.build(claim_debris={"code": "000000", "data": payload}, uncollected=two)
                out = p.run_checkin(mode="claim", tag="早间补领")
                text = "\n".join(out["lines"])
                self.assertEqual(p.paths().count(plugin.ZEEKR_API["claimDebris"]), 1)
                self.assertIn("未领净 2 项", text)
                self.assertIn("未确认", text)
                self.assertNotIn("🎉 全部完成！", text)

    def test_unconfirmed_response_is_not_replayed_even_with_polling(self):
        for response in ({"code": "PARSE_ERROR"}, {"code": "NETWORK_ERROR"}, {"code": "000000", "data": None}, {"code": "000000", "data": [None]}, {"code": "000000", "data": [{"success": False, "msg": "正在处理中，请勿重复提交！"}]}, {}):
            with self.subTest(response=response):
                p = self.build(claim_debris=response or {"code": "PARSE_ERROR"}, poll=True, waits="1,1,1", settle=1, max=10)
                result = p.run_checkin(mode="claim", tag="")
                self.assertEqual(p.paths().count(plugin.ZEEKR_API["claimDebris"]), 1)
                self.assertIn("未确认", "\n".join(result["lines"]))
                self.assertNotIn("🎉 全部完成！", "\n".join(result["lines"]))

    def test_unconfirmed_is_not_replayed_by_second_scan_in_same_run(self):
        p = self.build(claim_debris={"code": "PARSE_ERROR"})
        ctx = {}
        p._claim_all(ctx, lambda *_: None, lambda *_: None)
        second = p._claim_all(ctx, lambda *_: None, lambda *_: None)
        self.assertEqual(p.paths().count(plugin.ZEEKR_API["claimDebris"]), 1)
        self.assertEqual(len(second["failed"]), 1)
        self.assertIn("未确认", second["failed"][0]["reason"])

    def test_failed_claim_is_surfaced_not_reported_done(self):
        """一直领不掉 → 通知标题与正文都必须说清楚，不许写「全部完成」。"""
        p = self.build(claim_debris={"code": "000000", "data": [{"success": False, "msg": "系统繁忙"}]})
        out = p.run_checkin(mode="claim", tag="早间场")
        text = "\n".join(out["lines"])
        self.assertIn("❌ 碎片领取失败（步行3000步）: 系统繁忙", text)
        self.assertIn("未领净", text)
        self.assertNotIn("🎉 全部完成！", text)
        self.assertEqual(len(p.messages), 1)
        self.assertIn("未领净", p.messages[0]["title"])
        self.assertTrue(p.get_data("last_result")["warn"])

    def test_failed_item_is_retried_in_next_round(self):
        """poll 模式：失败项不会被记成已领，下一轮会再试（第 3 次成功）。"""
        tries = {"n": 0}

        def claim_debris(path, body, count):
            tries["n"] += 1
            if tries["n"] < 3:
                return {"code": "000000", "data": [{"success": False, "msg": "奖励尚未生成"}]}
            return {
                "code": "000000",
                "data": [{"success": True, "invoice": {"materialSnapshot": {"name": "藏羚羊"}}}],
            }

        p = self.build(claim_debris=claim_debris, poll=True, waits="1,1,1", settle=1, max=60)
        out = p.run_checkin(mode="claim", tag="轮询")
        text = "\n".join(out["lines"])
        self.assertGreaterEqual(tries["n"], 3, "失败项必须跨轮次重试")
        self.assertIn("🧩 碎片奖励: 藏羚羊", text)
        self.assertIn("复查确认", text)
        self.assertNotIn("未领净", text)

    def test_exhausted_attempts_report_remaining(self):
        """重试到上限仍领不到 → 明确报「仍有 N 项未领到」，不再假装领完。"""
        p = self.build(
            claim_debris={"code": "000000", "data": [{"success": False, "msg": "系统繁忙"}]},
            poll=True,
            waits="1,1,1",
            settle=1,
            max=60,
        )
        out = p.run_checkin(mode="claim", tag="轮询")
        text = "\n".join(out["lines"])
        self.assertIn("仍有 1 项未领到", text)
        self.assertIn("未领净 1 项", text)
        self.assertNotIn("🎉 全部完成！", text)

    def test_energy_claim_failure_is_surfaced(self):
        def uncollected(path, body, count):
            return {
                "code": "000000",
                "data": {"uncollectedVal": [{"id": "W1", "valDefineCode": plugin.VAL_WALK, "val": 77}]},
            }

        p = self.build(uncollected=uncollected)
        p.responses[plugin.ZEEKR_API["claimWalk"]] = {"code": "400001", "msg": "领取失败"}
        out = p.run_checkin(mode="claim", tag="")
        text = "\n".join(out["lines"])
        self.assertIn("❌ 能量球领取失败（77g）: 领取失败", text)
        self.assertIn("未领净", text)
        self.assertNotIn("🎉 全部完成！", text)


class EnergyReservationTest(unittest.TestCase):
    @staticmethod
    def balls(values):
        return [{"id": f"W{i}", "val": value} for i, value in enumerate(values)]

    def test_selection_and_safety(self):
        self.assertEqual(plugin.walk_threshold("off"), 0)
        self.assertEqual(plugin.walk_threshold("bad"), 2000)
        self.assertEqual(plugin.select_walk_balls(self.balls([900, 1000]), 2000), [])
        chosen = plugin.select_walk_balls(self.balls([900, 1100, 1000, 1001]), 2000)
        self.assertEqual(sum(i["val"] for i in chosen), 2000)
        self.assertIsNone(plugin.select_walk_balls([{"id": "bad", "val": "bad"}], 2000))
        import itertools
        values = [88, 997, 1103, 1240, 800, 153, 512, 1900]
        for threshold in [500, 1200, 2000, 2600]:
            possible = [sum(v for v, flag in zip(values, flags) if flag) for flags in itertools.product([0, 1], repeat=len(values))]
            expected = min(v for v in possible if v >= threshold)
            self.assertEqual(sum(i["val"] for i in plugin.select_walk_balls(self.balls(values), threshold)), expected)

    def test_flow_preserves_energy_but_claims_other_rewards(self):
        for state, values, expected in [("pending", [900, 1000], 0), ("pending", [900, 1100, 1000, 1001], 2), ("done", [2000, 500], 0), ("unknown", [2000, 500], 0)]:
            with self.subTest(state=state, values=values):
                p = FakePlugin()
                p._walk_threshold = 2000
                p._stop = False
                ctx = {}
                claimed = []
                tasks = [] if state == "unknown" else [{"name": "减碳2000g", "taskTakeDTO": {"currentComplete": int(state == "done"), "maxCompleteLimit": 1}}]
                p._get_tasks = lambda *_: tasks
                p._get_uncollected = lambda *_: {"walkList": self.balls(values), "debrisList": [{"id": "D"}], "integralList": [], "lotteryList": []}
                p._claim_walk = lambda ctx, items, out: claimed.extend(items) or {"val": sum(i["val"] for i in items), "failed": []}
                p._claim_debris = lambda *_: {"claimed": ["D"], "failed": []}
                p._claim_integral = lambda *_: {"val": 0, "failed": []}
                p._claim_seven_day_lottery = lambda *_: {"claimed": [], "failed": []}
                result = p._claim_all(ctx, lambda *_: None, lambda *_: None)
                self.assertEqual(len(claimed), expected)
                self.assertEqual(result["debrisCount"], 1)
                self.assertTrue(result["deferredEnergy"])
                self.assertFalse(result["failed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
