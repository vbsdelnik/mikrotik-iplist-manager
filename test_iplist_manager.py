#!/usr/bin/env python3

import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import iplist_manager as app


EXPORT = """
/ip firewall address-list remove [find list="ai_cidr4" dynamic=no];
:delay 5s
/ip firewall address-list
add list=ai_cidr4 address=192.0.2.0/25 comment=ai.example
add list=ai_cidr4 address=192.0.2.10 comment=duplicate.example;
/ip firewall address-list
add list="youtube_cidr4" address="192.0.2.128/25" comment="Video example";
"""


class PrototypeTests(unittest.TestCase):
    def invoke(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = app.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_no_arguments_prints_help_and_exits_successfully(self):
        code, out, error = self.invoke()
        self.assertEqual((code, error), (0, ""))
        self.assertIn("Commands:", out)
        self.assertIn("Examples:", out)

    def test_preview_collapses_duplicates_nested_and_adjacent_networks(self):
        plan = app.preview(app.parse_export(EXPORT), {"youtube", "ai"})
        self.assertEqual(plan["address_list"], "iplist-vpn")
        self.assertEqual(plan["categories"], {"ai": 2, "youtube": 1})
        self.assertEqual(plan["input_entries"], 3)
        self.assertEqual(plan["cidrs"], ["192.0.2.0/24"])
        self.assertEqual(plan["covered_ipv4_addresses"], 256)

    def test_preview_does_not_fill_gaps(self):
        export = (
            "add list=ai_cidr4 address=192.0.2.0/26\n"
            "add list=ai_cidr4 address=192.0.2.128/26"
        )
        plan = app.preview(app.parse_export(export), {"ai"})
        self.assertEqual(plan["cidrs"], ["192.0.2.0/26", "192.0.2.128/26"])
        self.assertEqual(plan["covered_ipv4_addresses"], 128)

    def test_invalid_export_is_rejected(self):
        for value in ("999.0.0.1", "2001:db8::/32", "192.0.2.1/24"):
            with self.subTest(value=value), self.assertRaisesRegex(app.ManagerError, "line 1"):
                app.parse_export(f"add list=ai_cidr4 address={value}")
        for text in ("", ":delay 5s", "# Error: invalid request"):
            with self.subTest(text=text), self.assertRaises(app.ManagerError):
                app.parse_export(text)

    def test_catalog_lists_groups_with_ipv4_entries(self):
        with patch.object(app, "fetch_iplist", return_value="youtube\nai\nai\n") as fetch:
            self.assertEqual(self.invoke("categories"), (0, "ai\nyoutube\n", ""))
        options = dict(fetch.call_args.args[1])
        self.assertEqual(options, {"format": "custom", "data": "cidr4", "template": "{group}"})

    def test_local_export_does_not_use_the_network(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(app, "https_get") as fetch:
            path = Path(temp) / "export.rsc"
            path.write_text(EXPORT, encoding="utf-8-sig")
            self.assertEqual(self.invoke("categories", "--file", str(path)), (0, "ai\nyoutube\n", ""))
            code, out, error = self.invoke("preview", "--json", "--file", str(path))
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(json.loads(out)["cidrs"], ["192.0.2.0/24"])
            code, out, error = self.invoke("preview", "--file", str(path), "missing")
            self.assertEqual((code, out), (1, ""))
            self.assertIn("No IPv4 entries for: missing", error)
            fetch.assert_not_called()

    def test_online_preview_queries_only_selected_groups(self):
        with patch.object(app, "https_get", return_value=EXPORT) as fetch:
            code, out, error = self.invoke("preview", "--json", "youtube", "ai", "ai")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(out)["cidrs"], ["192.0.2.0/24"])
        target = urlsplit(fetch.call_args.args[1])
        self.assertEqual(
            parse_qs(target.query),
            {"format": ["mikrotik"], "data": ["cidr4"], "group": ["ai", "youtube"]},
        )

    def test_online_preview_rejects_an_unrequested_group(self):
        with patch.object(app, "fetch_iplist", return_value=EXPORT):
            code, out, error = self.invoke("preview", "ai")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("outside the requested set", error)

    def test_router_check_uses_verified_https_and_get_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.toml"
            path.write_text(
                '[routeros]\nurl = "https://router.example.net:8443"\n'
                'username = "reader"\npassword = "fake-secret"\nca_file = "router-ca.pem"\ntimeout_seconds = 8\n',
                encoding="utf-8",
            )
            with (
                patch.object(app.ssl, "create_default_context") as tls,
                patch.object(app.http.client, "HTTPSConnection") as https,
            ):
                connection = https.return_value
                response = connection.getresponse.return_value
                response.status = 200
                response.read.return_value = b'[{"list":"iplist-vpn","address":"192.0.2.0/24"}]'
                code, out, error = self.invoke("--config", str(path), "check-router")
            self.assertEqual(code, 0)
            self.assertIn("iplist-vpn: 1 entries", out)
            self.assertEqual(error, "")
            tls.assert_called_once_with(cafile=str(path.parent / "router-ca.pem"))
            https.assert_called_once_with(
                "router.example.net", 8443, timeout=8, context=tls.return_value
            )
            method, target = connection.request.call_args.args
            headers = connection.request.call_args.kwargs["headers"]
            self.assertEqual(method, "GET")
            self.assertEqual(urlsplit(target).path, "/rest/ip/firewall/address-list")
            self.assertEqual(
                parse_qs(urlsplit(target).query),
                {"list": ["iplist-vpn"], ".proplist": ["list,address"]},
            )
            credentials = base64.b64decode(headers["Authorization"].removeprefix("Basic "))
            self.assertEqual(credentials, b"reader:fake-secret")
            connection.close.assert_called_once()

    def test_preview_compares_managed_entries_and_preserves_unmanaged_rows(self):
        def row(row_id, address, **fields):
            return {".id": row_id, "list": "iplist-vpn", "address": address, **fields}

        keep = row("*1", "192.0.2.0/24", comment="iplist-manager")
        duplicate = row("*2", "192.0.2.0/24", comment="iplist-manager")
        stale = row("*3", "198.51.100.0/24", comment="iplist-manager")
        disabled = row("*4", "203.0.113.8", comment="iplist-manager", disabled="true")
        manual = row("*5", "example.net", comment="manual")
        dynamic = row("*6", "203.0.113.8", comment="iplist-manager", dynamic="true")
        result = app.compare_router_list(
            ["192.0.2.0/24", "203.0.113.8/32"], [keep, duplicate, stale, disabled, manual, dynamic]
        )
        self.assertEqual(result["add"], ["203.0.113.8/32"])
        self.assertEqual(result["remove"], [duplicate, stale, disabled])
        self.assertEqual(result["keep"], [keep])
        self.assertEqual(result["unmanaged"], [manual, dynamic])

    def test_check_reads_the_default_preview_and_saves_a_separate_router_diff(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text(
                '[routeros]\nurl = "https://router.example.net"\n'
                'username = "reader"\npassword = "fake-secret"\n',
                encoding="utf-8",
            )
            preview_path = Path(temp) / "logs" / "preview.json"
            check_path = preview_path.with_name("check.json")
            managed = [{".id": "*1", "list": "iplist-vpn", "address": "192.0.2.0/24",
                        "comment": "iplist-manager"}]
            with (
                patch.object(app, "PREVIEW_REPORT", preview_path),
                patch.object(app, "CHECK_REPORT", check_path),
                patch.object(app, "fetch_iplist", return_value=EXPORT),
                patch.object(app, "https_get", return_value=json.dumps(managed)) as get,
            ):
                code, out, error = self.invoke("preview", "ai", "youtube")
                self.assertEqual((code, error), (0, ""))
                self.assertIn(f"Full report: {preview_path}", out)
                self.assertNotIn("192.0.2.0/24", out)
                get.assert_not_called()
                preview_text = preview_path.read_text(encoding="utf-8")
                self.assertNotIn("router_diff", json.loads(preview_text))
                code, out, error = self.invoke("--config", str(config), "check")
                self.assertEqual((code, error), (0, ""))
                self.assertIn("0 to add, 0 to remove, 1 to keep, 0 unmanaged", out)
                self.assertIn(f"Full report: {check_path}", out)
                self.assertEqual(preview_path.read_text(encoding="utf-8"), preview_text)
                checked = json.loads(check_path.read_text(encoding="utf-8"))
        self.assertEqual(checked["router_url"], "https://router.example.net")
        self.assertEqual(checked["router_diff"], {
            "add": [], "remove": [], "keep": managed, "unmanaged": []
        })
        get.assert_called_once()
        self.assertEqual(parse_qs(urlsplit(get.call_args.args[1]).query), {
            "list": ["iplist-vpn"], ".proplist": [".id,list,address,comment,disabled,dynamic"]
        })

    def test_check_accepts_a_custom_report_path(self):
        with tempfile.TemporaryDirectory() as temp:
            report = Path(temp) / "custom.json"
            report.write_text(json.dumps({
                "address_list": "iplist-vpn", "cidrs": ["192.0.2.0/24"],
            }), encoding="utf-8")
            config = Path(temp) / "config.toml"
            config.write_text('[routeros]\nurl = "https://router.example.net"\n', encoding="utf-8")
            checked = Path(temp) / "check.json"
            with (
                patch.object(app, "CHECK_REPORT", checked),
                patch.object(app, "read_router_list", return_value=[]),
            ):
                code, out, error = self.invoke("--config", str(config), "check", "--report", str(report))
            self.assertEqual((code, error), (0, ""))
            self.assertIn("1 to add", out)
            self.assertEqual(json.loads(checked.read_text())["router_diff"]["add"], ["192.0.2.0/24"])

    def test_check_requires_config_before_network_access(self):
        with patch.object(app, "https_get") as get:
            code, out, error = self.invoke("check")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Use --config FILE before check", error)
        get.assert_not_called()

    def test_check_and_apply_explain_missing_reports_before_network_access(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text("", encoding="utf-8")
            preview = Path(temp) / "logs" / "preview.json"
            wrong_path = Path(temp) / "logs" / "apply.rep"
            with patch.object(app, "PREVIEW_REPORT", preview), patch.object(app, "https_get") as get:
                for args, path, hint in (
                    (("check",), preview, "preview ai youtube"),
                    (("apply", "--report", str(wrong_path)), wrong_path, "check to create logs/check.json"),
                ):
                    with self.subTest(command=args[0]):
                        code, out, error = self.invoke("--config", str(config), *args)
                        self.assertEqual((code, out), (1, ""))
                        self.assertIn(f"Report file not found: {path}", error)
                        self.assertIn(hint, error)
            get.assert_not_called()

    def test_apply_without_report_prints_an_example(self):
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as exit:
            app.main(["--config", "config.toml", "apply"])
        self.assertEqual(exit.exception.code, 2)
        self.assertIn("Specify the checked report with --report.", error.getvalue())
        self.assertIn("apply --report logs/check.json", error.getvalue())

    def test_report_errors_explain_invalid_json_and_an_unchecked_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text("", encoding="utf-8")
            report = Path(temp) / "report.json"
            report.write_text("{", encoding="utf-8")
            code, out, error = self.invoke("--config", str(config), "check", "--report", str(report))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("at line 1, column 2", error)
            report.write_text(
                json.dumps({"address_list": "iplist-vpn", "cidrs": ["192.0.2.0/24"]}),
                encoding="utf-8",
            )
            code, out, error = self.invoke("--config", str(config), "apply", "--report", str(report))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("has no RouterOS comparison", error)
            self.assertIn("check to create logs/check.json", error)

    def test_apply_updates_managed_rows_and_is_safe_to_repeat(self):
        self.exercise_apply()

    def test_apply_rolls_back_after_an_ambiguous_delete(self):
        self.exercise_apply(fail_delete=True)

    def test_apply_rejects_a_stale_plan_before_writing(self):
        self.exercise_apply(stale=True)

    def exercise_apply(self, *, fail_delete=False, stale=False):
        target = "https://router.example.net"
        settings = {"url": target, "username": "writer", "password": "fake-secret"}
        old = {".id": "*1", "list": "iplist-vpn", "address": "198.51.100.1",
               "comment": "iplist-manager", "disabled": "true"}
        manual = {".id": "*2", "list": "iplist-vpn", "address": "192.0.2.9"}
        rows = [old, manual]
        desired = ["203.0.113.1/32"]
        plan = app.compare_router_list(desired, rows)
        operations = []

        def write(url, path, service, *, method, data=None, **options):
            operations.append(method)
            if method == "PUT":
                rows.append({**data, ".id": f"*{len(operations) + 2:X}"})
            elif method == "DELETE":
                row_id = path.rsplit("/", 1)[-1]
                rows[:] = [row for row in rows if row[".id"] != row_id]
                if fail_delete and row_id == old[".id"]:
                    raise app.ManagerError("Connection lost after delete")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report = root / "report.json"
            report.write_text(json.dumps({
                "router_url": target, "address_list": "iplist-vpn",
                "cidrs": desired, "router_diff": plan,
            }), encoding="utf-8")
            if stale:
                rows[0] = {**old, "address": "198.51.100.2"}
            with (
                patch.object(app, "PREVIEW_REPORT", root / "logs" / "preview.json"),
                patch.object(app, "fetch_router_list", side_effect=lambda *args: list(rows)),
                patch.object(app, "https_request", side_effect=write),
                redirect_stdout(io.StringIO()),
            ):
                if stale or fail_delete:
                    message = "changed since preview" if stale else "Restored managed entries"
                    with self.assertRaisesRegex(app.ManagerError, message):
                        app.apply_report(settings, root / "config.toml", report)
                else:
                    app.apply_report(settings, root / "config.toml", report)
                    app.apply_report(settings, root / "config.toml", report)
            snapshots = list((root / "logs").glob("apply-snapshot-*.json"))
            if stale:
                self.assertEqual((operations, snapshots), ([], []))
                return
            self.assertEqual(len(snapshots), 1)
            self.assertEqual(json.loads(snapshots[0].read_text())["entries"], [old, manual])

        self.assertIn(manual, rows)
        managed = [app.row_state(row) for row in rows if app.is_managed(row)]
        if fail_delete:
            self.assertEqual(operations, ["PUT", "DELETE", "PUT", "DELETE"])
            self.assertEqual(managed, [("198.51.100.1/32", True)])
        else:
            self.assertEqual(operations, ["PUT", "DELETE"])
            self.assertEqual(managed, [("203.0.113.1/32", False)])

    def test_router_rejects_unsafe_urls_before_authentication(self):
        for value in (
            "http://router.example.net",
            "https://reader:password@router.example.net",
            "https://router.example.net/rest",
        ):
            with self.subTest(url=value), patch.object(app, "https_get") as request:
                with self.assertRaises(app.ManagerError):
                    app.check_router({"url": value, "username": "reader"}, Path("config.toml"))
                request.assert_not_called()

    def test_router_requires_a_password_in_toml_before_connecting(self):
        for password in (None, "", 42):
            settings = {"url": "https://router.example.net", "username": "reader"}
            if password is not None:
                settings["password"] = password
            with self.subTest(password=password), patch.object(app, "https_get") as request:
                with self.assertRaisesRegex(app.ManagerError, r"routeros\.password"):
                    app.check_router(settings, Path("config.toml"))
                request.assert_not_called()

    def test_router_authentication_error_keeps_response_body_out_of_output(self):
        settings = {
            "url": "https://router.example.net", "username": "reader", "password": "fake-secret"
        }
        with patch.object(app.http.client, "HTTPSConnection") as https:
            response = https.return_value.getresponse.return_value
            response.status = 401
            with self.assertRaisesRegex(app.ManagerError, "HTTP 401") as error:
                app.check_router(settings, Path("config.toml"))
            self.assertNotIn("fake-secret", str(error.exception))
            response.read.assert_not_called()
            https.return_value.close.assert_called_once()

    def test_router_redirect_does_not_forward_credentials(self):
        settings = {
            "url": "https://router.example.net", "username": "reader", "password": "fake-secret"
        }
        with patch.object(app.http.client, "HTTPSConnection") as https:
            connection = https.return_value
            connection.getresponse.return_value.status = 302
            with self.assertRaisesRegex(app.ManagerError, "HTTP 302"):
                app.check_router(settings, Path("config.toml"))
            connection.request.assert_called_once()


if __name__ == "__main__":
    unittest.main()
