"""Tests for triagegate.py - stdlib unittest only, no network, no key.

Run:  python3 -m unittest discover -s tests -v

The live backend is tested with recorded response shapes and a
stubbed transport (unittest.mock over urlopen / _call). Flow tests
use a small stub backend defined here; TriageGate itself ships no
simulated mode. No test touches the network or a real API key.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import triagegate  # noqa: E402


def live_backend():
    backend = triagegate.LiveBackend("test-key")
    backend._sleep = lambda seconds: None    # never really wait
    backend.accounts = {"github": "acct-gh", "gmail": "acct-gm"}
    backend.user_id = "triage-user"
    return backend


def raw_issue(number=1, title="Something broke", labels=(), **extra):
    item = {"number": number, "title": title,
            "labels": [{"name": name} for name in labels],
            "user": {"login": "tester"},
            "html_url": f"https://github.com/microsoft/vscode/issues/{number}"}
    item.update(extra)
    return item


def classified(labels=(), title="Something broke"):
    issue = triagegate.normalize_issue(raw_issue(labels=labels, title=title))
    return triagegate.classify_issue(issue)


class ClassifierSeverityTests(unittest.TestCase):
    def test_regression_label_is_sev1(self):
        result = classified(labels=["regression"])
        self.assertEqual(result["severity"], "SEV1")
        self.assertIn("regression", result["why"])

    def test_crash_label_is_sev1(self):
        self.assertEqual(classified(labels=["crash"])["severity"], "SEV1")

    def test_security_label_is_sev1(self):
        self.assertEqual(classified(labels=["security"])["severity"], "SEV1")

    def test_data_loss_label_is_sev1(self):
        self.assertEqual(classified(labels=["data-loss"])["severity"], "SEV1")

    def test_crash_in_title_is_sev1_without_labels(self):
        result = classified(title="Editor crashes on startup")
        self.assertEqual(result["severity"], "SEV1")

    def test_regression_in_title_is_sev1(self):
        result = classified(title="Regression: find widget lost focus memory")
        self.assertEqual(result["severity"], "SEV1")

    def test_data_loss_in_title_is_sev1(self):
        result = classified(title="Data loss when saving a dirty file")
        self.assertEqual(result["severity"], "SEV1")

    def test_cve_in_title_is_sev1(self):
        result = classified(title="CVE-2026-1234 in the bundled parser")
        self.assertEqual(result["severity"], "SEV1")

    def test_bug_label_is_sev2(self):
        result = classified(labels=["bug"])
        self.assertEqual(result["severity"], "SEV2")

    def test_sev1_beats_bug_because_rules_are_ordered(self):
        result = classified(labels=["bug", "regression"])
        self.assertEqual(result["severity"], "SEV1")

    def test_feature_request_is_sev3(self):
        result = classified(labels=["feature-request"],
                            title="Add a split view for settings")
        self.assertEqual(result["severity"], "SEV3")

    def test_no_labels_no_signal_is_sev3(self):
        result = classified(title="Question about keybindings")
        self.assertEqual(result["severity"], "SEV3")
        self.assertIn("default intake severity", result["why"])


class ClassifierRoutingTests(unittest.TestCase):
    def test_area_label_routes_to_that_area(self):
        result = classified(labels=["bug", "terminal"])
        self.assertEqual(result["route"], "terminal")

    def test_editor_area_label_routes(self):
        result = classified(labels=["editor"])
        self.assertEqual(result["route"], "editor")

    def test_no_area_label_falls_back_to_triage_desk(self):
        result = classified(labels=["bug", "needs more info"])
        self.assertEqual(result["route"], "triage-desk")

    def test_non_area_labels_never_become_a_route(self):
        result = classified(labels=["regression"])
        self.assertEqual(result["route"], "triage-desk")

    def test_route_choice_is_deterministic_with_two_area_labels(self):
        # Labels are stored sorted; the first area label in that
        # order wins, every time, for the same payload.
        first = classified(labels=["terminal", "debug"])
        second = classified(labels=["debug", "terminal"])
        self.assertEqual(first["route"], second["route"])
        self.assertEqual(first["route"], "debug")


class NormalizeIssueTests(unittest.TestCase):
    def test_dict_labels_are_normalized(self):
        issue = triagegate.normalize_issue(
            raw_issue(labels=["Bug", " Terminal "]))
        self.assertEqual(issue["labels"], ["bug", "terminal"])

    def test_pull_requests_are_flagged_for_filtering(self):
        issue = triagegate.normalize_issue(
            raw_issue(pull_request={"url": "x"}))
        self.assertTrue(issue["is_pull_request"])

    def test_missing_number_raises(self):
        with self.assertRaises(ValueError):
            triagegate.normalize_issue({"title": "no number here"})

    def test_boolean_number_raises(self):
        with self.assertRaises(ValueError):
            triagegate.normalize_issue({"number": True, "title": "x"})

    def test_non_dict_item_raises(self):
        with self.assertRaises(ValueError):
            triagegate.normalize_issue("not an issue")

    def test_missing_title_and_user_still_normalize(self):
        issue = triagegate.normalize_issue({"number": 7})
        self.assertEqual(issue["title"], "(untitled)")
        self.assertEqual(issue["author"], "unknown")


class ExtractIssuesTests(unittest.TestCase):
    def test_live_details_envelope(self):
        payload = {"data": {"details": [{"number": 1}]}}
        self.assertEqual(triagegate._extract_issues(payload),
                         [{"number": 1}])

    def test_plain_list_and_response_data_envelopes(self):
        self.assertEqual(triagegate._extract_issues({"data": [1, 2]}), [1, 2])
        payload = {"data": {"response_data": {"issues": [3]}}}
        self.assertEqual(triagegate._extract_issues(payload), [3])

    def test_present_but_empty_list_is_a_real_zero(self):
        self.assertEqual(triagegate._extract_issues({"data": {"details": []}}),
                         [])

    def test_unknown_envelope_raises_instead_of_reporting_zero(self):
        with self.assertRaises(triagegate.LiveError):
            triagegate._extract_issues({"data": {"something_else": True}})

    def test_scalar_data_raises(self):
        with self.assertRaises(triagegate.LiveError):
            triagegate._extract_issues({"data": 42})


class DraftIdTests(unittest.TestCase):
    def test_verified_response_data_shape(self):
        payload = {"data": {"response_data": {"id": "r-123"}}}
        self.assertEqual(
            triagegate._extract_draft_id(payload, "GMAIL_CREATE_EMAIL_DRAFT"),
            "r-123")

    def test_older_top_level_id_shape(self):
        payload = {"data": {"draft_id": "d-9"}}
        self.assertEqual(
            triagegate._extract_draft_id(payload, "GMAIL_CREATE_EMAIL_DRAFT"),
            "d-9")

    def test_no_draft_id_is_a_failure_not_a_draft_named_none(self):
        with self.assertRaises(triagegate.LiveError):
            triagegate._extract_draft_id({"data": {}}, "GMAIL_CREATE_EMAIL_DRAFT")


class SlugPickingTests(unittest.TestCase):
    def test_exact_slug_beats_plausible_keyword_matches(self):
        slugs = ["GITHUB_LIST_ISSUES_ASSIGNED_TO_ME",
                 "GITHUB_ISSUES_LIST_FOR_REPO"]
        picked = triagegate._pick_slug(
            slugs, exact=("GITHUB_ISSUES_LIST_FOR_REPO",),
            keywords=("ISSUES_LIST_FOR_REPO",),
            exclude=("ASSIGNED",))
        self.assertEqual(picked, "GITHUB_ISSUES_LIST_FOR_REPO")

    def test_keyword_fallback_never_picks_an_excluded_tool(self):
        slugs = ["GITHUB_LIST_ISSUES_ASSIGNED_TO_ME"]
        picked = triagegate._pick_slug(
            slugs, keywords=("LIST_ISSUES",), exclude=("ASSIGNED",))
        self.assertIsNone(picked)

    def test_no_match_returns_none_so_the_caller_raises(self):
        self.assertIsNone(triagegate._pick_slug([], keywords=("X",)))


class IssuePaginationTests(unittest.TestCase):
    def backend_with_pages(self, pages, page_number_pages=None):
        backend = live_backend()
        seen = []

        def execute_slug(slug, toolkit, arguments, fallback_arguments=None):
            seen.append(dict(arguments))
            if "page_number" in arguments:
                batch = (page_number_pages or pages)[
                    arguments["page_number"] - 1]
            else:
                batch = pages[arguments.get("page", 1) - 1]
            return {"data": {"details": batch}}

        backend._execute_slug = execute_slug
        backend.seen_arguments = seen
        return backend

    def test_all_pr_first_page_does_not_starve_the_limit(self):
        pr = {"number": 1, "pull_request": {"url": "x"}}
        issue = {"number": 2, "title": "Real issue"}
        backend = self.backend_with_pages([[pr] * 10, [issue]])
        collected = backend._fetch_issue_pages(
            "GITHUB_ISSUES_LIST_FOR_REPO", "o", "r", want=1, per_page=10)
        self.assertIn(issue, collected)
        self.assertEqual(len(backend.seen_arguments), 2)

    def test_pagination_stops_on_a_short_page(self):
        backend = self.backend_with_pages([[{"number": 1}]])
        collected = backend._fetch_issue_pages(
            "GITHUB_ISSUES_LIST_FOR_REPO", "o", "r", want=5, per_page=10)
        self.assertEqual(len(collected), 1)
        self.assertEqual(len(backend.seen_arguments), 1)

    def test_pagination_is_capped(self):
        full_page = [{"number": n, "pull_request": {"url": "x"}}
                     for n in range(10)]
        backend = self.backend_with_pages([full_page] * 5)
        backend._fetch_issue_pages(
            "GITHUB_ISSUES_LIST_FOR_REPO", "o", "r", want=5, per_page=10)
        self.assertLessEqual(len(backend.seen_arguments),
                             triagegate.LiveBackend.MAX_ISSUE_PAGES + 1)

    def test_repeated_page_is_deduplicated_and_stops(self):
        page = [{"number": n} for n in range(10)]
        backend = self.backend_with_pages([page, page, page])
        collected = backend._fetch_issue_pages(
            "GITHUB_ISSUES_LIST_FOR_REPO", "o", "r", want=25, per_page=10)
        numbers = [item["number"] for item in collected]
        self.assertEqual(numbers, list(range(10)))   # no duplicates

    def test_page_number_fallback_when_page_argument_is_ignored(self):
        first = [{"number": n} for n in range(10)]
        second = [{"number": n} for n in range(10, 20)]
        # The tool ignores `page` (always returns page 1) but
        # honours `page_number`.
        backend = live_backend()
        calls = []

        def execute_slug(slug, toolkit, arguments, fallback_arguments=None):
            calls.append(dict(arguments))
            if "page_number" in arguments:
                batch = second if arguments["page_number"] == 2 else first
            else:
                batch = first
            return {"data": {"details": batch}}

        backend._execute_slug = execute_slug
        collected = backend._fetch_issue_pages(
            "GITHUB_ISSUES_LIST_FOR_REPO", "o", "r", want=15, per_page=10)
        numbers = {item["number"] for item in collected}
        self.assertTrue(set(range(10, 20)) <= numbers)
        self.assertTrue(any("page_number" in c for c in calls))


class ExecuteSlugTests(unittest.TestCase):
    def test_tool_level_failure_flag_raises_despite_http_200(self):
        backend = live_backend()
        backend._call = lambda method, path, body=None: (
            200, {"successful": False, "error": {"message": "tool broke"}})
        with self.assertRaises(triagegate.LiveError):
            backend._execute_slug("GMAIL_SEND_EMAIL", "gmail", {})

    def test_fallback_arguments_retry_only_on_validation_errors(self):
        backend = live_backend()
        seen = []

        def flaky(method, path, body=None):
            seen.append(body["arguments"])
            if len(seen) == 1:
                raise triagegate.LiveError("bad arguments", status=422)
            return 200, {"successful": True, "data": {}}

        backend._call = flaky
        backend._execute_slug("GMAIL_CREATE_EMAIL_DRAFT", "gmail",
                              {"recipient_email": "a@b.c"},
                              fallback_arguments={"to": "a@b.c"})
        self.assertEqual(seen[1], {"to": "a@b.c"})

    def test_fallback_is_not_retried_on_auth_failure(self):
        backend = live_backend()
        calls = []

        def unauthorized(method, path, body=None):
            calls.append(1)
            raise triagegate.LiveError("unauthorized", status=401)

        backend._call = unauthorized
        with self.assertRaises(triagegate.LiveError):
            backend._execute_slug("GMAIL_CREATE_EMAIL_DRAFT", "gmail",
                                  {"recipient_email": "a@b.c"},
                                  fallback_arguments={"to": "a@b.c"})
        self.assertEqual(len(calls), 1)   # no duplicate attempt

    def test_missing_connected_account_raises(self):
        backend = live_backend()
        backend.accounts = {}
        with self.assertRaises(triagegate.LiveError):
            backend._execute_slug("GMAIL_SEND_EMAIL", "gmail", {})


class HttpBehaviourTests(unittest.TestCase):
    def http_error(self, code, body):
        return urllib.error.HTTPError(
            "https://backend.composio.dev", code, "err", {},
            io.BytesIO(body if isinstance(body, bytes)
                       else json.dumps(body).encode()))

    def call_with_urlopen(self, effect):
        backend = live_backend()
        patch_kwargs = ({"side_effect": effect}
                        if isinstance(effect, BaseException)
                        else {"return_value": effect})
        with mock.patch.object(triagegate.urllib.request, "urlopen",
                               **patch_kwargs):
            return backend._call("GET", "/api/v3/tools")

    def test_401_points_at_the_api_key(self):
        err = self.http_error(401, {"message": "unauthorized"})
        with self.assertRaises(triagegate.LiveError) as ctx:
            self.call_with_urlopen(err)
        self.assertEqual(ctx.exception.status, 401)
        self.assertIn("COMPOSIO_API_KEY", str(ctx.exception))

    def test_429_is_named_as_rate_limiting(self):
        err = self.http_error(429, {"message": "slow down"})
        with self.assertRaises(triagegate.LiveError) as ctx:
            self.call_with_urlopen(err)
        self.assertIn("rate limited", str(ctx.exception))

    def test_non_json_success_body_raises_live_error(self):
        class FakeResponse:
            status = 200

            def read(self):
                return b"<html>not json</html>"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        with self.assertRaises(triagegate.LiveError):
            self.call_with_urlopen(FakeResponse())


class StubBackend:
    """Test-only backend double for flow tests. TriageGate itself
    ships no simulated mode; this stub exists so the flow and the
    gate can be tested without a network or a key."""

    label = "LIVE"

    def __init__(self, issues):
        self._issues = issues
        self.sent = []
        self.drafts = []

    def create_session(self, user_id, toolkits):
        return "sess_test_123"

    def meta_tools(self):
        return ["COMPOSIO_SEARCH_TOOLS", "COMPOSIO_MANAGE_CONNECTIONS",
                "COMPOSIO_MULTI_EXECUTE_TOOL"]

    def authorize(self, toolkit):
        return {"toolkit": toolkit, "status": "CONNECTED"}

    def search_tools(self, query):
        return {"query": query,
                "tools_found_per_toolkit": {"github": 100, "gmail": 23}}

    def execute(self, tool_slug, arguments=None):
        arguments = arguments or {}
        if tool_slug == "GITHUB_LIST_ISSUES_FOR_A_REPOSITORY":
            return {"successful": True, "data": {"issues": self._issues}}
        if tool_slug == "GMAIL_CREATE_EMAIL_DRAFT":
            draft = {"draft_id": "draft_test_1",
                     "to": arguments.get("to"),
                     "subject": arguments.get("subject")}
            self.drafts.append(draft)
            return {"successful": True, "data": draft}
        if tool_slug == "GMAIL_SEND_EMAIL":
            self.sent.append(dict(arguments))
            return {"successful": True, "data": {"status": "SENT"}}
        return {"successful": False, "error": f"unknown tool {tool_slug}"}


def flow_issues():
    return [
        raw_issue(number=280001, title="Terminal crashes on launch",
                  labels=["bug", "terminal"]),
        raw_issue(number=280002, title="Add a minimap zoom control",
                  labels=["feature-request", "editor"]),
        raw_issue(number=280003, title="Regression: settings sync drops keys",
                  labels=["regression", "settings-sync"]),
        raw_issue(number=280004, title="A pull request, not an issue",
                  labels=["bug"], pull_request={"url": "x"}),
    ]


class GateFlowTests(unittest.TestCase):
    def run_stub(self, decide):
        backend = StubBackend(flow_issues())
        result, log = triagegate.run_flow(
            backend, owner="microsoft", repo="vscode", limit=10,
            recipient="desk@example.com", decide=decide)
        return backend, result, log

    def test_deny_keeps_draft_and_sends_nothing(self):
        backend, result, _ = self.run_stub(lambda: False)
        self.assertFalse(result["sent"])
        self.assertEqual(backend.sent, [])
        self.assertEqual(len(backend.drafts), 1)

    def test_approve_sends_exactly_once(self):
        backend, result, _ = self.run_stub(lambda: True)
        self.assertTrue(result["sent"])
        self.assertEqual(len(backend.sent), 1)

    def test_no_decide_callable_defaults_to_deny(self):
        backend = StubBackend(flow_issues())
        result, _ = triagegate.run_flow(
            backend, owner="microsoft", repo="vscode", limit=10,
            recipient="desk@example.com", decide=None)
        self.assertFalse(result["sent"])
        self.assertEqual(backend.sent, [])

    def test_pull_requests_are_filtered_before_the_limit(self):
        _, result, _ = self.run_stub(lambda: False)
        numbers = [item["number"] for item in result["triaged"]]
        self.assertNotIn(280004, numbers)
        self.assertEqual(len(numbers), 3)

    def test_flow_classifies_and_routes(self):
        _, result, _ = self.run_stub(lambda: False)
        by_number = {i["number"]: i for i in result["triaged"]}
        self.assertEqual(by_number[280001]["severity"], "SEV1")
        self.assertEqual(by_number[280001]["route"], "terminal")
        self.assertEqual(by_number[280002]["severity"], "SEV3")
        self.assertEqual(by_number[280002]["route"], "editor")
        self.assertEqual(by_number[280003]["severity"], "SEV1")
        self.assertEqual(by_number[280003]["route"], "settings-sync")

    def test_failed_issue_listing_raises_instead_of_triaging_nothing(self):
        class BrokenBackend(StubBackend):
            def execute(self, tool_slug, arguments=None):
                if tool_slug == "GITHUB_LIST_ISSUES_FOR_A_REPOSITORY":
                    return {"successful": False, "error": "boom"}
                return super().execute(tool_slug, arguments)

        with self.assertRaises(RuntimeError):
            triagegate.run_flow(BrokenBackend([]), owner="microsoft",
                                repo="vscode", limit=5,
                                recipient="desk@example.com",
                                decide=lambda: False)

    def test_limit_below_one_is_rejected(self):
        with self.assertRaises(ValueError):
            triagegate.run_flow(StubBackend([]), limit=0,
                                recipient="desk@example.com")


class GateDecisionTests(unittest.TestCase):
    def test_conflicting_flags_raise(self):
        with self.assertRaises(ValueError):
            triagegate.make_gate_decision(approve=True, deny=True)

    def test_interactive_gate_needs_an_explicit_yes(self):
        self.assertTrue(triagegate.make_gate_decision(
            interactive=True, input_fn=lambda prompt: "yes"))
        self.assertFalse(triagegate.make_gate_decision(
            interactive=True, input_fn=lambda prompt: "send it"))
        self.assertFalse(triagegate.make_gate_decision(
            interactive=True, input_fn=lambda prompt: ""))

    def test_interactive_gate_eof_is_a_deny_not_a_traceback(self):
        def closed_stdin(prompt):
            raise EOFError

        self.assertFalse(triagegate.make_gate_decision(
            interactive=True, input_fn=closed_stdin))

    def test_non_interactive_no_flags_defaults_to_deny(self):
        notes = []
        self.assertFalse(triagegate.make_gate_decision(out=notes.append))
        self.assertTrue(any("DENY" in note for note in notes))


class EntryPointTests(unittest.TestCase):
    def test_conflicting_gate_flags_exit_2_before_any_backend(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code = triagegate.main(["--live", "--approve", "--deny"])
        self.assertEqual(code, 2)

    def test_no_live_flag_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code = triagegate.main([])
        self.assertEqual(code, 2)

    def test_live_without_key_exits_2_with_instructions(self):
        env = {k: v for k, v in os.environ.items()
               if k != "COMPOSIO_API_KEY"}
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(triagegate.Path, "exists",
                                  return_value=False), \
                contextlib.redirect_stderr(stderr):
            code = triagegate.main(["--live"])
        self.assertEqual(code, 2)
        self.assertIn("COMPOSIO_API_KEY", stderr.getvalue())

    def test_live_backend_without_key_raises(self):
        with self.assertRaises(triagegate.LiveError):
            triagegate.LiveBackend("")


class RunRecordTests(unittest.TestCase):
    def sample_result(self):
        return {
            "session_id": "trs_test_session",
            "sent": False,
            "draft": {"draft_id": "r-test-draft"},
            "triaged": [
                {"number": 280001, "title": "Terminal crashes on launch",
                 "severity": "SEV1", "route": "terminal",
                 "labels": ["bug", "terminal"]},
                {"number": 280002, "title": "Add a minimap zoom control",
                 "severity": "SEV3", "route": "editor",
                 "labels": ["editor", "feature-request"]},
            ],
        }

    def test_record_carries_the_run_fields(self):
        record = triagegate.build_run_record(
            self.sample_result(), "microsoft", "vscode",
            "desk@example.com", {"github": 100, "gmail": 23})
        self.assertEqual(record["repo"], "microsoft/vscode")
        self.assertEqual(record["session_id"], "trs_test_session")
        self.assertEqual(record["draft_id"], "r-test-draft")
        self.assertEqual(record["gate_decision"], "DENIED")
        self.assertFalse(record["sent"])
        self.assertEqual(record["tools_found"], {"github": 100, "gmail": 23})
        self.assertEqual(record["issue_count"], 2)
        first = record["issues"][0]
        self.assertEqual(first["number"], 280001)
        self.assertEqual(first["severity"], "SEV1")
        self.assertEqual(first["route"], "terminal")
        self.assertEqual(first["labels"], ["bug", "terminal"])
        self.assertTrue(record["run_id"])
        self.assertTrue(record["timestamp"])

    def test_approved_run_records_approved(self):
        result = self.sample_result()
        result["sent"] = True
        record = triagegate.build_run_record(
            result, "microsoft", "vscode", "desk@example.com", {})
        self.assertEqual(record["gate_decision"], "APPROVED")
        self.assertTrue(record["sent"])

    def test_write_run_record_round_trips_as_json(self):
        record = triagegate.build_run_record(
            self.sample_result(), "microsoft", "vscode",
            "desk@example.com", {"github": 100, "gmail": 23})
        with tempfile.TemporaryDirectory() as tmp:
            path = triagegate.write_run_record(record, runs_dir=tmp)
            self.assertEqual(path.name, "latest.json")
            loaded = json.loads(path.read_text())
        self.assertEqual(loaded, record)


class SummaryTests(unittest.TestCase):
    def test_summary_names_repo_severities_and_gate(self):
        _, result, _ = GateFlowTests().run_stub(lambda: False)
        body = triagegate.format_summary("microsoft", "vscode",
                                         result["triaged"])
        self.assertIn("microsoft/vscode", body)
        self.assertIn("SEV1 x2", body)
        self.assertIn("gated by a human approval decision", body)

    def test_empty_summary_says_zero_honestly(self):
        body = triagegate.format_summary("microsoft", "vscode", [])
        self.assertIn("0 open issue(s) triaged", body)
        self.assertIn("No open issues to triage", body)


if __name__ == "__main__":
    unittest.main()
