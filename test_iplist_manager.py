#!/usr/bin/env python3

import base64
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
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
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.run_logs = Path(directory.name) / "runs"
        log_dir = patch.object(app, "RUN_LOG_DIR", self.run_logs)
        log_dir.start()
        self.addCleanup(log_dir.stop)

    def invoke(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = app.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_get_json_preserves_stdout_and_creates_a_run_log(self):
        with patch.object(app, "fetch_iplist", return_value=EXPORT):
            code, out, error = self.invoke("get", "--json", "ai", "youtube")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(out)["cidrs"], ["192.0.2.0/24"])
        log, = self.run_logs.glob("*_get_*.log")
        text = log.read_text(encoding="utf-8")
        self.assertIn("Command: get", text)
        self.assertIn("Downloading IPv4 export from IPList", text)
        self.assertIn("Aggregating and verifying IPv4 coverage", text)
        self.assertIn("output CIDRs=1", text)
        self.assertIn("Finished with exit code 0", text)

    def test_run_log_displays_progress_on_a_terminal_and_redacts_errors(self):
        stderr = io.StringIO()
        stderr.isatty = lambda: True
        with redirect_stderr(stderr), app.RunLog("apply", self.run_logs) as run:
            run.password = "never-include-this-password"
            run.stage("Adding entries", total=2)
            run.progress(2)
            run.fail("Request error: never-include-this-password")
        self.assertIn("[####################] Adding entries: 2/2 (100%)", stderr.getvalue())
        self.assertIn("Run log:", stderr.getvalue())
        log, = self.run_logs.glob("*_apply_*.log")
        text = log.read_text(encoding="utf-8")
        self.assertIn("Stopped: Adding entries (2/2)", text)
        self.assertIn("ERROR Request error: [redacted]", text)
        self.assertNotIn("never-include-this-password", text)
        self.assertIn("Finished with exit code 1", text)

    def test_no_arguments_prints_help_and_exits_successfully(self):
        code, out, error = self.invoke()
        self.assertEqual((code, error), (0, ""))
        self.assertIn("Commands:", out)
        self.assertIn("Examples:", out)

    def test_get_collapses_duplicates_nested_and_adjacent_networks(self):
        plan = app.build_ip_list(app.parse_export(EXPORT), {"youtube", "ai"})
        self.assertEqual(plan["address_list"], "iplist-vpn")
        self.assertEqual(plan["categories"], {"ai": 2, "youtube": 1})
        self.assertEqual(plan["input_entries"], 3)
        self.assertEqual(plan["cidrs"], ["192.0.2.0/24"])
        self.assertEqual(plan["covered_ipv4_addresses"], 256)

    def test_get_does_not_fill_gaps(self):
        export = (
            "add list=ai_cidr4 address=192.0.2.0/26\n"
            "add list=ai_cidr4 address=192.0.2.128/26"
        )
        plan = app.build_ip_list(app.parse_export(export), {"ai"})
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
            self.assertEqual(self.invoke("sets"), (0, "ai\nyoutube\n", ""))
        options = dict(fetch.call_args.args[1])
        self.assertEqual(options, {"format": "custom", "data": "cidr4", "template": "{group}"})

    def test_local_export_does_not_use_the_network(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(app, "https_get") as fetch:
            path = Path(temp) / "export.rsc"
            path.write_text(EXPORT, encoding="utf-8-sig")
            self.assertEqual(self.invoke("sets", "--file", str(path)), (0, "ai\nyoutube\n", ""))
            code, out, error = self.invoke("get", "--json", "--input", str(path))
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(json.loads(out)["cidrs"], ["192.0.2.0/24"])
            code, out, error = self.invoke("get", "--input", str(path), "missing")
            self.assertEqual((code, out), (1, ""))
            self.assertIn("No IPv4 entries for: missing", error)
            fetch.assert_not_called()

    def test_online_get_queries_only_selected_groups(self):
        with patch.object(app, "https_get", return_value=EXPORT) as fetch:
            code, out, error = self.invoke("get", "--json", "youtube", "ai", "ai")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(out)["cidrs"], ["192.0.2.0/24"])
        target = urlsplit(fetch.call_args.args[1])
        self.assertEqual(
            parse_qs(target.query),
            {"format": ["mikrotik"], "data": ["cidr4"], "group": ["ai", "youtube"]},
        )

    def test_get_all_downloads_full_export_once_without_a_group_filter(self):
        with patch.object(app, "https_get", return_value=EXPORT) as fetch:
            code, out, error = self.invoke("get", "--all", "--json")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(set(json.loads(out)["categories"]), {"ai", "youtube"})
        fetch.assert_called_once()
        self.assertEqual(parse_qs(urlsplit(fetch.call_args.args[1]).query),
                         {"format": ["mikrotik"], "data": ["cidr4"]})

    def test_get_all_rejects_category_names_and_local_input(self):
        with patch.object(app, "https_get") as fetch:
            for args in (("youtube",), ("--input", "export.rsc")):
                with self.subTest(args=args):
                    code, out, error = self.invoke("get", "--all", *args)
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn("Use --all on its own or with --json", error)
        fetch.assert_not_called()

    def test_get_requires_categories_for_download_before_using_network(self):
        with patch.object(app, "https_get") as get:
            code, out, error = self.invoke("get")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Specify at least one category to download", error)
        get.assert_not_called()

    def test_online_get_rejects_an_unrequested_group(self):
        with patch.object(app, "fetch_iplist", return_value=EXPORT):
            code, out, error = self.invoke("get", "ai")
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
                code, out, error = self.invoke("--config", str(path), "test-conn")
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

    def test_get_compares_managed_entries_and_preserves_unmanaged_rows(self):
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

    def test_check_reads_the_default_ip_list_and_saves_a_separate_router_diff(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text(
                '[routeros]\nurl = "https://router.example.net"\n'
                'username = "reader"\npassword = "fake-secret"\n',
                encoding="utf-8",
            )
            ip_list_path = Path(temp) / "ip-list.json"
            check_path = ip_list_path.with_name("deploy.json")
            managed = [{".id": "*1", "list": "iplist-vpn", "address": "192.0.2.0/24",
                        "comment": "iplist-manager"}]
            with (
                patch.object(app, "IP_LIST_PATH", ip_list_path),
                patch.object(app, "DEPLOY_PLAN_PATH", check_path),
                patch.object(app, "fetch_iplist", return_value=EXPORT),
                patch.object(app, "https_get", return_value=json.dumps(managed)) as get,
            ):
                code, out, error = self.invoke("get", "ai", "youtube")
                self.assertEqual((code, error), (0, ""))
                self.assertIn(f"IP list: {ip_list_path}", out)
                self.assertNotIn("192.0.2.0/24", out)
                get.assert_not_called()
                ip_list_text = ip_list_path.read_text(encoding="utf-8")
                self.assertNotIn("router_diff", json.loads(ip_list_text))
                code, out, error = self.invoke("--config", str(config), "check")
                self.assertEqual((code, error), (0, ""))
                self.assertIn("0 to add, 0 to remove, 1 to keep, 0 unmanaged", out)
                self.assertIn(f"Deployment plan: {check_path}", out)
                self.assertEqual(ip_list_path.read_text(encoding="utf-8"), ip_list_text)
                checked = json.loads(check_path.read_text(encoding="utf-8"))
        self.assertEqual(checked["router_url"], "https://router.example.net")
        self.assertEqual(checked["kind"], "deployment-plan")
        self.assertEqual(checked["source"], {
            "path": str(ip_list_path.absolute()), "sha256": sha256(ip_list_text.encode("utf-8")).hexdigest()
        })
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
                "kind": "ip-list", "address_list": "iplist-vpn", "cidrs": ["192.0.2.0/24"],
            }), encoding="utf-8")
            config = Path(temp) / "config.toml"
            config.write_text('[routeros]\nurl = "https://router.example.net"\n', encoding="utf-8")
            checked = Path(temp) / "deploy.json"
            with (
                patch.object(app, "DEPLOY_PLAN_PATH", checked),
                patch.object(app, "read_router_list", return_value=[]),
            ):
                code, out, error = self.invoke("--config", str(config), "check", "--input", str(report))
            self.assertEqual((code, error), (0, ""))
            self.assertIn("1 to add", out)
            self.assertEqual(json.loads(checked.read_text())["router_diff"]["add"], ["192.0.2.0/24"])

    def test_check_requires_config_before_network_access(self):
        with patch.object(app, "https_get") as get:
            code, out, error = self.invoke("check")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Use --config FILE before check", error)
        self.assertIn("./iplist_manager.py --config config.toml check", error)
        self.assertIn("config.example.toml", error)
        get.assert_not_called()

    def test_check_and_apply_explain_missing_reports_before_network_access(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text("", encoding="utf-8")
            preview = Path(temp) / "ip-list.json"
            wrong_path = Path(temp) / "logs" / "apply.rep"
            with patch.object(app, "IP_LIST_PATH", preview), patch.object(app, "https_get") as get:
                for args, path, hint in (
                    (("check",), preview, "get ai youtube"),
                    (("apply", "--input", str(wrong_path)), wrong_path, "check to create json/deploy.json"),
                ):
                    with self.subTest(command=args[0]):
                        code, out, error = self.invoke("--config", str(config), *args)
                        self.assertEqual((code, out), (1, ""))
                        self.assertIn(f"File not found: {path}", error)
                        self.assertIn(hint, error)
                        self.assertIn(f"{args[0]} --input FILE", error)
            get.assert_not_called()

    def test_apply_uses_deploy_json_unless_input_is_set(self):
        with patch.object(app, "apply_report") as apply, patch.object(app, "read_config", return_value={}):
            self.assertEqual(self.invoke("--config", "config.toml", "apply"), (0, "", ""))
            self.assertEqual(apply.call_args.args[2], Path("json/deploy.json"))
            self.assertEqual(
                self.invoke("--config", "config.toml", "apply", "--input", "custom.json"), (0, "", "")
            )
            self.assertEqual(apply.call_args.args[2], Path("custom.json"))

    def test_report_errors_explain_invalid_json_and_an_unchecked_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "config.toml"
            config.write_text("", encoding="utf-8")
            report = Path(temp) / "report.json"
            report.write_text("{", encoding="utf-8")
            code, out, error = self.invoke("--config", str(config), "check", "--input", str(report))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("at line 1, column 2", error)
            report.write_text(
                json.dumps({"kind": "ip-list", "address_list": "iplist-vpn", "cidrs": ["192.0.2.0/24"]}),
                encoding="utf-8",
            )
            code, out, error = self.invoke("--config", str(config), "apply", "--input", str(report))
            self.assertEqual((code, out), (1, ""))
            self.assertIn("is not a valid deployment-plan file", error)
            self.assertIn("check to create json/deploy.json", error)

    def test_remove_exact_host_leaves_broader_manual_and_dynamic_entries(self):
        self.exercise_remove(["192.0.2.1", "192.0.2.2"], ["*1"])

    def test_remove_all_dry_run_does_not_write_or_create_snapshots(self):
        self.exercise_remove(["--all", "--dry-run"], [], dry_run=True)

    def test_remove_all_deletes_only_managed_static_entries(self):
        self.exercise_remove(["--all"], ["*1", "*2"])

    def test_remove_restores_managed_rows_after_a_partial_failure(self):
        self.exercise_remove(["--all"], ["*1", "*2"], fail=True)

    def exercise_remove(self, args, deleted_ids, *, dry_run=False, fail=False):
        first = {".id": "*1", "list": "iplist-vpn", "address": "192.0.2.1", "comment": "iplist-manager"}
        broad = {".id": "*2", "list": "iplist-vpn", "address": "192.0.2.0/24", "comment": "iplist-manager"}
        manual = {".id": "*3", "list": "iplist-vpn", "address": "192.0.2.1", "comment": "manual"}
        dynamic = {".id": "*4", "list": "iplist-vpn", "address": "192.0.2.1",
                   "comment": "iplist-manager", "dynamic": "true"}
        rows = [first, broad, manual, dynamic]
        before = list(rows)
        deletes = []
        puts = []

        def write(url, target, service, *, method, data=None, **options):
            if method == "DELETE":
                row_id = target.rsplit("/", 1)[-1]
                deletes.append(row_id)
                if fail and row_id == "*2":
                    raise app.ManagerError("Delete failed")
                rows[:] = [row for row in rows if row[".id"] != row_id]
            elif method == "PUT":
                puts.append(data["address"])
                rows.append({**data, ".id": "*5"})

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config = root / "config.toml"
            config.write_text(
                '[routeros]\nurl = "https://router.example.net"\n'
                'username = "writer"\npassword = "fake-secret"\n', encoding="utf-8"
            )
            logs = root / "logs"
            with (
                patch.object(app, "APPLY_LOG_DIR", logs),
                patch.object(app, "fetch_router_list", side_effect=lambda *unused: list(rows)),
                patch.object(app, "https_request", side_effect=write),
            ):
                code, out, error = self.invoke("--config", str(config), "remove", *args)
            self.assertEqual(deletes, deleted_ids)
            self.assertIn(manual, rows)
            self.assertIn(dynamic, rows)
            if dry_run:
                self.assertEqual((code, error, rows), (0, "", before))
                self.assertIn("2 managed entries would be removed", out)
                self.assertFalse(logs.exists())
                self.assertFalse(puts)
                return
            snapshots = list(logs.glob("remove-snapshot-*.json"))
            self.assertEqual(len(snapshots), 1)
            self.assertEqual(json.loads(snapshots[0].read_text())["entries"], before)
            if fail:
                self.assertEqual(code, 1)
                self.assertIn("Restored managed entries", error)
                log, = self.run_logs.glob("*_remove_*.log")
                log_text = log.read_text(encoding="utf-8")
                self.assertIn("DELETE *2 (192.0.2.0/24) failed", log_text)
                self.assertIn("Rollback verified", log_text)
                self.assertIn("Finished with exit code 1", log_text)
                self.assertEqual(puts, ["192.0.2.1/32"])
                self.assertEqual(
                    sorted(app.row_state(row) for row in rows if app.is_managed(row)),
                    sorted(app.row_state(row) for row in before if app.is_managed(row)),
                )
            else:
                self.assertEqual((code, error), (0, ""))
                self.assertEqual(rows, [row for row in before if row[".id"] not in deleted_ids])
                self.assertFalse(puts)
                if "192.0.2.2" in args:
                    self.assertIn("No exact managed entry for: 192.0.2.2/32", out)

    def test_remove_requires_an_explicit_selection(self):
        with patch.object(app, "router_connection") as connect:
            code, out, error = self.invoke("remove")
        self.assertEqual((code, error), (0, ""))
        self.assertIn("--all | IP/CIDR", out)
        connect.assert_not_called()

    def test_remove_rejects_all_combined_with_specific_entries(self):
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as exit:
            app.main(["remove", "--all", "192.0.2.1"])
        self.assertEqual(exit.exception.code, 2)
        self.assertIn("Choose --all or specific IP/CIDR entries.", error.getvalue())

    def test_router_update_reuses_one_connection_for_writes_and_verification(self):
        def row(row_id, address):
            return {".id": row_id, "list": "iplist-vpn", "address": address, "comment": "iplist-manager"}

        def reply(status, payload=None):
            content = b"" if payload is None else json.dumps(payload).encode("utf-8")
            return Mock(status=status, **{"read.return_value": content})

        before = [row("*1", "192.0.2.1"), row("*2", "192.0.2.2")]
        after = [row("*3", "192.0.2.3"), row("*4", "192.0.2.4")]
        settings = {"url": "https://router.example.net", "username": "writer", "password": "fake-secret"}
        url, options = app.router_connection(settings, Path("config.toml"))
        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(app.http.client, "HTTPSConnection") as https,
        ):
            connection = https.return_value
            connection.getresponse.side_effect = [
                reply(201), reply(201), reply(200, before + after),
                reply(204), reply(204), reply(200, after),
            ]
            with patch.object(app, "APPLY_LOG_DIR", Path(temp)):
                app.update_router_list(
                    url, options, before,
                    add=["192.0.2.3/32", "192.0.2.4/32"], remove=before, operation="apply",
                )
        https.assert_called_once_with("router.example.net", None, timeout=10, context=options["context"])
        self.assertEqual(
            [request.args[0] for request in connection.request.call_args_list],
            ["PUT", "PUT", "GET", "DELETE", "DELETE", "GET"],
        )
        self.assertEqual(connection.getresponse.call_count, 6)
        connection.close.assert_called_once()

    def test_apply_updates_managed_rows_and_is_safe_to_repeat(self):
        self.exercise_apply()

    def test_apply_rolls_back_after_an_ambiguous_delete(self):
        self.exercise_apply(fail_delete=True)

    def test_apply_rejects_a_stale_plan_before_writing(self):
        self.exercise_apply(stale=True)

    def test_apply_rejects_a_changed_input_list_before_contacting_router(self):
        self.exercise_apply(source_changed=True)

    def exercise_apply(self, *, fail_delete=False, stale=False, source_changed=False):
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
            ip_list = root / "ip-list.json"
            ip_list.write_text(json.dumps({
                "kind": "ip-list", "address_list": "iplist-vpn", "cidrs": desired,
            }), encoding="utf-8")
            report = root / "deploy.json"
            report.write_text(json.dumps({
                "kind": "deployment-plan", "router_url": target, "address_list": "iplist-vpn",
                "cidrs": desired, "router_diff": plan,
                "source": {"path": str(ip_list), "sha256": sha256(ip_list.read_bytes()).hexdigest()},
            }), encoding="utf-8")
            if source_changed:
                ip_list.write_text(json.dumps({
                    "kind": "ip-list", "address_list": "iplist-vpn", "cidrs": ["203.0.113.2/32"],
                }), encoding="utf-8")
            if stale:
                rows[0] = {**old, "address": "198.51.100.2"}
            with (
                patch.object(app, "APPLY_LOG_DIR", root / "logs"),
                patch.object(app, "fetch_router_list", side_effect=lambda *args: list(rows)) as read,
                patch.object(app, "https_request", side_effect=write),
                redirect_stdout(io.StringIO()) as output,
            ):
                if source_changed:
                    with self.assertRaisesRegex(app.ManagerError, "changed since check"):
                        app.apply_report(settings, root / "config.toml", report)
                    read.assert_not_called()
                elif stale or fail_delete:
                    message = "changed since check" if stale else "Restored managed entries"
                    with self.assertRaisesRegex(app.ManagerError, message):
                        app.apply_report(settings, root / "config.toml", report)
                else:
                    app.apply_report(settings, root / "config.toml", report)
                    app.apply_report(settings, root / "config.toml", report)
                    self.assertIn("1 added, 1 removed. Total: 2 entries (1 managed).", output.getvalue())
                    self.assertIn("No changes. Total: 2 entries (1 managed).", output.getvalue())
            snapshots = list((root / "logs").glob("apply-snapshot-*.json"))
            if stale or source_changed:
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
