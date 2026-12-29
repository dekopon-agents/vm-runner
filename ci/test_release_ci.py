import unittest
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import release_notes
import verify_release_ci as release


def check(name="test", status="completed", conclusion="success", suite=1, app="github-actions"):
    return dict(name=name, status=status, conclusion=conclusion,
                check_suite={"id": suite}, app={"slug": app})


def versions(version):
    package = f'name = "vm-runner"\nversion = "{version}"\n'
    return {"Cargo.toml": "[package]\n" + package, "Cargo.lock": "[[package]]\n" + package,
            "openapi.yaml": f"info:\n  version: {version}\n"}


class ReleaseSourceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(TemporaryDirectory())))
        release.git("init", "-q", "-b", "main")
        release.git("config", "user.name", "test")
        release.git("config", "user.email", "test@example.com")
        release.git("remote", "add", "origin", ".")
        self.base = self.commit({"src.rs": "original", **versions("1.2.2")})
        self.tip = self.commit({"README.md": "new"})

    def commit(self, files, *parents):
        for name, text in files.items():
            Path(name).write_text(text)
        release.git("add", ".")
        if parents:
            args = [arg for parent in parents for arg in ("-p", parent)]
            return release.git("commit-tree", release.git("write-tree"), *args, "-m", "release")
        release.git("commit", "-qm", "source")
        return release.git("rev-parse", "HEAD")

    def verify(self, sha, tag="v1.2.3", *, lightweight=False):
        release.git("checkout", "-q", "--detach", sha)
        if lightweight:
            release.git("tag", tag)
        else:
            release.git("tag", "-a", tag, "-m", tag)
        release.verify_release("owner/repo", tag, sha)

    def test_a_green_main_commit_passes_at_the_tip_and_after_main_advances(self):
        with patch.object(release, "ci_checks", return_value=[check()]) as checks:
            self.verify(self.tip)
            checks.assert_called_once_with("owner/repo", self.tip)
            checks.reset_mock()
            self.verify(self.base, "guest-v2.0.0")
            checks.assert_called_once_with("owner/repo", self.base)

    def test_a_release_commit_uses_its_green_parent_on_main(self):
        sha = self.commit({**versions("1.2.3"), "CHANGELOG.md": "notes"}, self.tip)
        with patch.object(release, "ci_checks", return_value=[check()]) as checks:
            self.verify(sha)
        checks.assert_called_once_with("owner/repo", self.tip)

    def test_a_release_cannot_change_source_files(self):
        with self.assertRaisesRegex(SystemExit, "unexpected files: src.rs"):
            self.verify(self.commit({"src.rs": "changed"}, self.tip))

    def test_a_version_bump_cannot_also_change_dependencies(self):
        files = versions("1.2.3")
        files["Cargo.toml"] += '\n[dependencies]\nexample = "2"\n'
        with self.assertRaisesRegex(SystemExit, "only set the vm-runner version to 1.2.3 in Cargo.toml"):
            self.verify(self.commit(files, self.tip))

    def test_a_release_cannot_use_a_parent_outside_main(self):
        parent = self.commit({"src.rs": "changed"}, self.tip)
        with self.assertRaisesRegex(SystemExit, f"parent {parent} is not on main"):
            self.verify(self.commit(versions("1.2.3"), parent))

    def test_a_release_cannot_have_two_parents(self):
        with self.assertRaisesRegex(SystemExit, "exactly one parent"):
            self.verify(self.commit(versions("1.2.3"), self.tip, self.base))

    def test_a_release_is_refused_when_its_parents_ci_failed(self):
        with patch.object(release, "ci_checks", return_value=[check(conclusion="failure")]), \
                patch.object(release.time, "monotonic", side_effect=[0, 1200]), \
                self.assertRaisesRegex(SystemExit, f"CI did not pass for {self.tip}"):
            self.verify(self.commit(versions("1.2.3"), self.tip))

    def test_a_lightweight_tag_cannot_release_a_main_commit(self):
        with self.assertRaisesRegex(SystemExit, "must be an annotated tag"):
            self.verify(self.tip, lightweight=True)

    def test_a_moved_tag_cannot_release_the_event_commit(self):
        release.git("tag", "-a", "guest-v2.0.0", self.base, "-m", "guest")
        with self.assertRaisesRegex(SystemExit, f"must both point to {self.tip}"):
            release.verify_release("owner/repo", "guest-v2.0.0", self.tip)

    def test_both_release_lines_require_a_bare_three_part_version(self):
        for tag in ("guest-vlatest", "guest-v01.2.3", "v1.2", "v1.2.3-rc"):
            with self.subTest(tag=tag), self.assertRaisesRegex(SystemExit, "Invalid release tag"):
                release.verify_release("owner/repo", tag, self.tip)

    def test_guest_notes_include_changes_from_an_unpublished_tag(self):
        release.git("tag", "guest-v0.11.0")
        Path("images/guest").mkdir(parents=True)
        Path("src").mkdir()
        self.commit({"images/guest/build.sh": "new", "src/files.rs": "new", "Cargo.lock": "new"})
        release.git("tag", "guest-v0.11.1")
        self.commit({"README.md": "unrelated"})
        release.git("tag", "guest-v0.11.2")
        with patch.object(release_notes, "api_pages", return_value=[
            [{"tag_name": "v1.0.0", "draft": False, "published_at": "2026-03-01T00:00:00Z"},
             {"tag_name": "guest-v0.11.1", "draft": True, "published_at": None}],
        ]):
            previous = release_notes.previous_release("owner/repo", "guest-v0.11.2")
        self.assertEqual(release_notes.guest_changes(previous),
                         "## Guest files changed since guest-v0.11.0\n\n"
                         "- Cargo.lock\n- images/guest/build.sh\n- src/files.rs\n")

    def test_guest_notes_list_each_shared_file_when_it_alone_changes(self):
        Path("src").mkdir()
        paths = ("src/config.rs", "src/telemetry.rs")
        self.commit({path: "original" for path in paths})
        for index, path in enumerate(paths):
            with self.subTest(path=path):
                previous = f"guest-v0.11.{index}"
                release.git("tag", previous)
                self.commit({path: "changed"})
                self.assertEqual(release_notes.guest_changes(previous),
                                 f"## Guest files changed since {previous}\n\n- {path}\n")

    def test_each_image_uses_its_last_publication_across_release_pages(self):
        with patch.object(release_notes, "api_pages", return_value=[
            [{"tag_name": "guest-v1.2.0", "draft": False, "published_at": "2026-01-01T00:00:00Z"},
             {"tag_name": "v2.0.0", "draft": False, "published_at": "2026-03-01T00:00:00Z"}],
            [{"tag_name": "guest-v1.3.0", "draft": False, "published_at": "2026-02-01T00:00:00Z"}],
        ]):
            self.assertEqual(release_notes.previous_release("owner/repo", "guest-v1.4.0"), "guest-v1.3.0")
            self.assertEqual(release_notes.previous_release("owner/repo", "v2.0.1"), "v2.0.0")
            for tag in ("guest-v1.3.0", "v2.0.0"):
                with self.assertRaisesRegex(SystemExit, f"A release already exists for {tag}"):
                    release_notes.previous_release("owner/repo", tag)


class ReleaseCiTests(unittest.TestCase):
    def test_only_the_ci_workflows_github_actions_checks_can_authorize_release(self):
        with patch.object(release, "api_pages", side_effect=[
            [{"workflow_runs": [{"name": "CI", "check_suite_id": 1}]}],
            [{"check_runs": [check(), check(suite=2), check(app="other")]}],
        ]):
            self.assertEqual(release.ci_checks("owner/repo", "sha"), [check()])

    def test_empty_pending_failed_or_cancelled_checks_do_not_pass(self):
        for checks in ([], [check(status="in_progress", conclusion=None)],
                       [check(conclusion="failure")], [check(conclusion="cancelled")],
                       [check(), check(conclusion="neutral")]):
            with self.subTest(checks=checks):
                self.assertFalse(release.green(checks))
        self.assertTrue(release.green([check(), check(conclusion="skipped")]))

    def test_pending_checks_are_polled_then_pass(self):
        with patch.object(release, "ci_checks", side_effect=[[], [check()]]), \
                patch.object(release.time, "monotonic", return_value=0), \
                patch.object(release.time, "sleep") as sleep:
            release.wait_for_ci("owner/repo", "sha")
        sleep.assert_called_once_with(20)

    def test_failed_checks_time_out_with_their_names_and_conclusions(self):
        with patch.object(release, "ci_checks", return_value=[check(conclusion="failure")]), \
                patch.object(release.time, "monotonic", side_effect=[0, 1200]), \
                patch("builtins.print") as output, self.assertRaises(SystemExit):
            release.wait_for_ci("owner/repo", "sha")
        output.assert_called_once_with("test: completed / failure", flush=True)
