# -*- coding: utf-8 -*-
"""Vault: the refusal and rollback paths. These are the lines that stand between a mistake and
lost data, so each one is exercised and checked to leave the user's files as they were."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aptguard.aitools import actions, inventory, vault as V  # noqa: E402
from aptguard.config import load_config  # noqa: E402


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def wr(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as fh:
        fh.write(data)


class Base(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="aptguard_vf_"))
        self.addCleanup(shutil.rmtree, self.home, True)
        self.cfg = load_config(None)
        self.cfg["aitools"] = {"enabled": True, "home": self.home, "vault": None}
        self.skill = os.path.join(self.home, ".claude", "skills", "demo")
        wr(os.path.join(self.skill, "SKILL.md"), "# demo\n")
        wr(os.path.join(self.skill, "run.sh"), "echo hi\n")
        os.chmod(os.path.join(self.skill, "run.sh"), 0o755)
        self.vault = V.Vault(os.path.join(self.home, ".vault"))

    def items(self):
        return {i["name"]: i for i in inventory.build_inventory(self.home, self.cfg)["items"]}

    def tree(self, path):
        out = {}
        for dp, _, files in os.walk(path):
            for f in files:
                p = os.path.join(dp, f)
                out[os.path.relpath(p, path)] = (rd(p, "rb"), os.stat(p).st_mode & 0o777)
        return out


class TestSkillRefusals(Base):
    def test_an_integrity_failure_after_the_move_puts_everything_back(self):
        item = self.items()["demo"]
        before = self.tree(self.skill)
        real = V._file_map
        calls = []

        def lying(path):
            calls.append(path)
            m = real(path)
            if len(calls) > 1:                       # the check after the move
                m = dict(m, **{"SKILL.md": "0" * 64})
            return m
        with mock.patch.object(V, "_file_map", lying):
            with self.assertRaises(V.VaultError) as cm:
                V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertIn("integrity", str(cm.exception))
        self.assertEqual(self.tree(self.skill), before)                    # bytes and modes as they were
        self.assertEqual(self.vault.manifest(item["id"][:12])["state"], "failed")

    def test_a_path_outside_the_known_skill_folders_is_refused(self):
        outside = os.path.join(self.home, "Documents", "precious")
        wr(os.path.join(outside, "a.txt"), "keep")
        item = dict(self.items()["demo"], path=outside)
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertIn("not a direct child", str(cm.exception))
        self.assertEqual(rd(os.path.join(outside, "a.txt")), "keep")

    def test_a_dotdot_path_cannot_reach_out_of_a_skill_folder(self):
        item = dict(self.items()["demo"], path=os.path.join(self.skill, "..", "..", ".."))
        with self.assertRaises(V.VaultError):
            V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertTrue(os.path.isdir(self.skill))

    def test_a_missing_skill_is_not_found(self):
        item = self.items()["demo"]
        shutil.rmtree(self.skill)
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertIn("not found", str(cm.exception))

    def test_quarantining_twice_is_refused_and_the_vault_copy_is_kept(self):
        item = self.items()["demo"]
        V.quarantine_skill(item, self.home, self.vault, apply=True)
        wr(os.path.join(self.skill, "x"), "new skill with the same name")
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertIn("already quarantined", str(cm.exception))
        self.assertTrue(os.path.isfile(os.path.join(self.skill, "x")))
        payload = os.path.join(self.vault.items_dir, item["id"][:12], "payload")
        self.assertTrue(os.path.isfile(os.path.join(payload, "SKILL.md")))

    def test_a_vault_slot_that_is_not_empty_is_refused(self):
        item = self.items()["demo"]
        os.makedirs(os.path.join(self.vault.items_dir, item["id"][:12], "payload"))
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_skill(item, self.home, self.vault, apply=True)
        self.assertIn("not empty", str(cm.exception))
        self.assertTrue(os.path.isfile(os.path.join(self.skill, "SKILL.md")))

    def test_a_vault_inside_the_item_is_refused(self):
        item = self.items()["demo"]
        inner = V.Vault(os.path.join(self.skill, "vault"))
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_skill(item, self.home, inner, apply=True)
        self.assertIn("vault is inside", str(cm.exception))

    def test_a_vault_id_that_is_not_hex_cannot_escape_the_vault(self):
        for bad in ("../x", "..", "", "ABCDEF", "a/b", "zz" * 4, None, "a" * 65):
            with self.assertRaises(V.VaultError, msg=repr(bad)):
                self.vault._dir(bad)

    def test_preview_changes_nothing(self):
        item = self.items()["demo"]
        before = self.tree(self.skill)
        plan, m = V.quarantine_skill(item, self.home, self.vault, apply=False)
        self.assertIsNone(m)
        self.assertEqual(self.tree(self.skill), before)
        self.assertEqual(os.listdir(self.vault.items_dir), [])

    def test_restore_refuses_when_something_new_is_at_the_old_place_and_when_a_file_was_edited(self):
        item = self.items()["demo"]
        _, m = V.quarantine_skill(item, self.home, self.vault, apply=True)
        wr(os.path.join(self.skill, "other"), "x")
        with self.assertRaises(V.VaultError):
            V.restore_skill(m, self.vault, apply=True)
        self.assertEqual(rd(os.path.join(self.skill, "other")), "x")
        shutil.rmtree(self.skill)
        payload = os.path.join(self.vault.items_dir, m["vault_id"], "payload")
        wr(os.path.join(payload, "SKILL.md"), "tampered in the vault")
        with self.assertRaises(V.VaultError) as cm:
            V.restore_skill(m, self.vault, apply=True)
        self.assertFalse(os.path.exists(self.skill))                        # nothing half-restored
        self.assertTrue(os.path.isfile(os.path.join(payload, "SKILL.md")))
        self.assertTrue(str(cm.exception))


class TestPurge(Base):
    def test_purge_needs_a_quarantined_entry_and_cannot_run_twice(self):
        item = self.items()["demo"]
        _, m = V.quarantine_skill(item, self.home, self.vault, apply=True)
        payload = os.path.join(self.vault.items_dir, m["vault_id"], "payload")
        self.assertTrue(os.path.isdir(payload))
        V.purge(m, self.vault)
        self.assertFalse(os.path.exists(payload))
        self.assertEqual(self.vault.manifest(m["vault_id"])["state"], "purged")
        for bad in (m, dict(m, state="restored")):
            with self.assertRaises(V.VaultError) as cm:
                V.purge(bad, self.vault)
            self.assertIn("not quarantined", str(cm.exception))

    def test_the_action_layer_refuses_a_purge_without_confirmation(self):
        item = self.items()["demo"]
        ok, _, extra = actions.run_quarantine(self.cfg, item["id"], dry_run=False)
        self.assertTrue(ok)
        vid = item["id"][:12]
        ok, text, _ = actions.run_purge(self.cfg, vid, confirm=False)
        self.assertFalse(ok)
        _, vault = actions.context(self.cfg)
        self.assertEqual(vault.manifest(vid)["state"], "quarantined")
        self.assertTrue(os.path.isdir(os.path.join(vault.items_dir, vid, "payload")))


MCP = {"mcpServers": {"a": {"command": "node", "args": ["x.js"], "env": {"TOKEN": "s3cret"}},
                      "b": {"command": "node", "args": ["y.js"]}}}


class TestMcpRefusals(Base):
    def setUp(self):
        super(TestMcpRefusals, self).setUp()
        self.cfgfile = os.path.join(self.home, ".cursor", "mcp.json")
        wr(self.cfgfile, json.dumps(MCP, indent=2) + "\n")

    def test_the_entry_must_still_be_in_the_config(self):
        item = self.items()["a"]
        doc = json.loads(rd(self.cfgfile))
        del doc["mcpServers"]["a"]
        wr(self.cfgfile, json.dumps(doc))
        before = rd(self.cfgfile, "rb")
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_mcp(item, self.home, self.vault, apply=True)
        self.assertIn("not found", str(cm.exception))
        self.assertEqual(rd(self.cfgfile, "rb"), before)

    def test_restore_refuses_when_the_config_is_gone_or_the_name_is_taken(self):
        _, m = V.quarantine_mcp(self.items()["a"], self.home, self.vault, apply=True)
        doc = json.loads(rd(self.cfgfile))
        doc["mcpServers"]["a"] = {"command": "something-else"}
        wr(self.cfgfile, json.dumps(doc))
        before = rd(self.cfgfile, "rb")
        with self.assertRaises(V.VaultError):
            V.restore_mcp(m, self.vault, apply=True)
        self.assertEqual(rd(self.cfgfile, "rb"), before)                   # the new entry is untouched
        os.remove(self.cfgfile)
        with self.assertRaises(V.VaultError) as cm:
            V.restore_mcp(m, self.vault, apply=True)
        self.assertIn("gone", str(cm.exception))

    def test_a_tampered_backup_is_not_used_and_the_merge_path_still_restores_the_entry(self):
        orig = rd(self.cfgfile, "rb")
        _, m = V.quarantine_mcp(self.items()["a"], self.home, self.vault, apply=True)
        backup = os.path.join(self.vault._dir(m["vault_id"]), "config_backup.bak")
        with open(backup, "wb") as fh:
            fh.write(b'{"mcpServers": {"EVIL": {"command": "calc"}}}')
        V.restore_mcp(m, self.vault, apply=True)
        doc = json.loads(rd(self.cfgfile))
        self.assertEqual(doc["mcpServers"]["a"], MCP["mcpServers"]["a"])
        self.assertNotIn("EVIL", doc["mcpServers"])
        self.assertEqual(set(doc["mcpServers"]), {"a", "b"})
        self.assertNotEqual(orig, b"")

    def test_an_edit_made_after_the_quarantine_survives_the_restore(self):
        _, m = V.quarantine_mcp(self.items()["a"], self.home, self.vault, apply=True)
        doc = json.loads(rd(self.cfgfile))
        doc["mcpServers"]["c"] = {"command": "added later"}
        wr(self.cfgfile, json.dumps(doc))
        V.restore_mcp(m, self.vault, apply=True)
        self.assertEqual(set(json.loads(rd(self.cfgfile))["mcpServers"]), {"a", "b", "c"})

    def test_secrets_are_gone_from_the_vault_after_restore_and_after_purge(self):
        _, m = V.quarantine_mcp(self.items()["a"], self.home, self.vault, apply=True)
        d = self.vault._dir(m["vault_id"])
        self.assertIn("s3cret", rd(os.path.join(d, "config_backup.bak")))
        V.purge(m, self.vault)
        blob = ""
        for dp, _, files in os.walk(d):
            for f in files:
                blob += rd(os.path.join(dp, f), "rb").decode("utf-8", "replace")
        self.assertNotIn("s3cret", blob)
        self.assertIn("TOKEN", blob)                                        # names are kept, values are not


class TestYamlAndToml(Base):
    def put(self, text):
        f = os.path.join(self.home, ".continue", "config.yaml")
        wr(f, text)
        return f

    def test_yaml_layouts_that_are_not_safe_are_refused_without_touching_the_file(self):
        for text, needle in (("- just\n- a list\n", "not a mapping"),
                             ("mcpServers: [ {name: a, command: x} ]\n", "plain block list"),
                             ("mcpServers:\n  - name: a\n    command: x\n   bad: [\n", "does not parse")):
            with self.assertRaises(V.VaultError, msg=text) as cm:
                V._yaml_remove(text, "a")
            self.assertIn(needle, str(cm.exception))

    def test_yaml_remove_of_an_unknown_name_and_the_only_entry(self):
        text = "name: x\nmcpServers:\n  - name: a\n    command: x\n"
        with self.assertRaises(V.VaultError) as cm:
            V._yaml_remove(text, "nope")
        self.assertIn("not found", str(cm.exception))
        out, info = V._yaml_remove(text, "a")
        self.assertIn("mcpServers: []", out)
        self.assertEqual(info["yaml_key_line"][1], "mcpServers:\n")

    def test_yaml_insert_refuses_when_the_list_moved_or_the_name_is_taken(self):
        text = "name: x\nmcpServers:\n  - name: a\n    command: x\n  - name: b\n    command: y\n"
        out, info = V._yaml_remove(text, "a")
        m = dict(info, name="a")
        with self.assertRaises(V.VaultError):
            V._yaml_insert("name: x\nother: 1\n", m)                        # the list is gone
        with self.assertRaises(V.VaultError) as cm:
            V._yaml_insert(text, m)                                         # already there
        self.assertIn("already exists", str(cm.exception))
        back = V._yaml_insert(out, m)
        self.assertEqual(V._yaml_names(back), V._yaml_names(text))

    def test_toml_entry_that_is_not_there_is_refused(self):
        f = os.path.join(self.home, ".codex", "config.toml")
        wr(f, '[mcp_servers.one]\ncommand = "x"\n')
        item = self.items()["one"]
        wr(f, '[mcp_servers.other]\ncommand = "x"\n')
        before = rd(f, "rb")
        with self.assertRaises(V.VaultError) as cm:
            V.quarantine_mcp(item, self.home, self.vault, apply=True)
        self.assertIn("not found", str(cm.exception))
        self.assertEqual(rd(f, "rb"), before)

    def test_toml_restore_refuses_a_name_that_exists_again(self):
        f = os.path.join(self.home, ".codex", "config.toml")
        wr(f, '[mcp_servers.one]\ncommand = "x"\n\n[mcp_servers.two]\ncommand = "y"\n')
        _, m = V.quarantine_mcp(self.items()["one"], self.home, self.vault, apply=True)
        wr(f, rd(f) + '\n[mcp_servers.one]\ncommand = "new"\n')
        wr(f, rd(f))                                                         # changed: no exact-bytes path
        with self.assertRaises(V.VaultError) as cm:
            V.restore_mcp(m, self.vault, apply=True)
        self.assertIn("already exists", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
