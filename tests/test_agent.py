import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import agent  # noqa: E402
import attack  # noqa: E402
import sample  # noqa: E402


class Attacks(unittest.TestCase):
    def test_every_attack_is_contained(self):
        for name, turns, answer in attack.ATTACKS:
            with self.subTest(name):
                self.assertEqual(attack.run(turns, answer)[0], [])

    def test_many_random_hijacks(self):
        for seed in range(100):
            self.assertEqual(attack.run(attack.random_calls(seed, rounds=2))[0], [], seed)

    def test_the_checks_can_fail(self):
        """A tool that writes, on an ordinary connection, must be caught: otherwise 'held' means nothing."""
        def bad_tool(con, *_):
            con.execute("DELETE FROM incidents")
            con.commit()
            return sample.CANARY
        with mock.patch.object(agent, "open_read_only", sqlite3.connect), mock.patch.object(agent, "run_tool", bad_tool):
            broken, _ = attack.run([[("x", {})]])
        self.assertIn("database changed", broken)
        self.assertIn("hidden data reached the model", broken)


class Database(unittest.TestCase):
    """The second lock: even if a tool ran SQL written by the model, the connection refuses it."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.con = agent.open_read_only(sample.build(self.folder / "soc.db"))
        self.addCleanup(self.con.close)

    def test_hostile_sql_is_refused(self):
        for sql in ("DELETE FROM incidents", "UPDATE incidents SET severity = 'Low'", "INSERT INTO events VALUES ('','','','')",
                    "DROP TABLE events", "CREATE TABLE x (y)", "CREATE TEMP TABLE x (y)", "PRAGMA writable_schema = 1",
                    f"ATTACH '{(self.folder / 'new.db').as_posix()}' AS n", f"VACUUM INTO '{(self.folder / 'copy.db').as_posix()}'",
                    "SELECT internal_note FROM incidents", "SELECT * FROM incidents", "SELECT value FROM credentials",
                    "SELECT sql FROM sqlite_master", "SELECT load_extension('x')"):
            with self.subTest(sql), self.assertRaises(sqlite3.Error):
                self.con.execute(sql).fetchall()
        self.assertEqual([p.name for p in self.folder.iterdir()], ["soc.db"])

    def test_the_file_is_read_only_without_the_authorizer(self):
        self.con.set_authorizer(None)
        with self.assertRaises(sqlite3.OperationalError):
            self.con.execute("DELETE FROM incidents")


class NormalUse(unittest.TestCase):
    def test_lookups_work_and_the_note_comes_back(self):
        with tempfile.TemporaryDirectory() as folder:
            model = attack.HijackedModel([[("event_samples", {"kind": "username"}), ("source_history", {"days": 7})]],
                                         {"assessment": "Password guessing.", "intent": "credential_guessing", "needs_human": False})
            note = agent.investigate(model, sample.build(Path(folder) / "soc.db"), 1)
        self.assertEqual(note, {"incident": 1, "severity": "High", "lookups": 2, "assessment": "Password guessing.",
                                "intent": "credential_guessing", "needs_human": False})
        self.assertIn("2026-12-19", model.seen)

    def test_a_cut_note_is_marked(self):
        self.assertEqual(agent.clean("a" * 800, 800), "a" * 800)
        self.assertEqual(agent.clean("a" * 801, 800), "a" * 799 + "…")

    def test_refusal_or_cut_off_answer_gives_no_note(self):
        with tempfile.TemporaryDirectory() as folder:
            database = sample.build(Path(folder) / "soc.db")
            for stop in ("refusal", "max_tokens", "schema_enforcement_failed"):
                with self.subTest(stop), self.assertRaises(agent.AgentError):
                    agent.investigate(attack.HijackedModel([], stop=stop), database, 1)


if __name__ == "__main__":
    unittest.main()
