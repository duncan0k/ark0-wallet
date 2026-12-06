"""Fake-only harness tests: python3 -m unittest discover -s tools/privnet -p test_privnet.py."""
import contextlib
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import privnet as p
import checks


class Harness(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name, value in (("DIR", str(self.root / "net")), ("BIN", str(self.root / "bin")),
                            ("SRC", str(self.root / "src")), ("SITE", str(self.root / "old")),
                            ("UTIL", str(self.root / "util"))):
            patcher = patch.object(p, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        Path(p.DIR).mkdir()
        Path(p.BIN).mkdir()
        for file in (Path(p.BIN) / "bitcoind", Path(p.BIN) / "bitcoin-cli", Path(p.UTIL)):
            file.write_bytes(file.name.encode())
        self.net = dict(challenge="51", m5=True, h5=300, v2_first_height=160, rules=True,
                        tripwires=["tx:0", "tx:1"], lattice_tripwires=["tx:2", "tx:3", "tx:4"],
                        coinbase_address="fixed", time_base=100,
                        outputs={name: dict(outpoint=outpoint, spent=False, height=None)
                                 for name, outpoint in zip(
                                     ("standing-0", "standing-1", "m3-drill", "lattice-drill"),
                                     ("tx:0", "tx:2", "tx:1", "tx:4"))})
        p.save_network(self.net)

    def test_node_options(self):
        for mode in (False, True):
            net = dict(self.net, m5=mode)
            for name, port in p.NODES.items():
                expected = [f"-datadir={p.path(name)}", "-signet", "-signetchallenge=51", f"-rpcport={port}",
                            f"-port={port + 1}", "-bind=127.0.0.1", "-rpcuser=wallet",
                            "-rpcpassword=privnet-wallet-rpc", "-txindex=1", "-txospenderindex=1",
                            "-blockfilterindex=1", "-fallbackfee=0.0002", "-dnsseed=0", "-fixedseeds=0",
                            "-listenonion=0", "-debug=net"]
                expected += [f"-addnode=127.0.0.1:{other + 1}" for node, other in p.NODES.items() if node != name]
                expected += ["-signetmldsa44=120", "-signettripwire=130@tx:0,tx:1", "-signetslhdsa128s=140"]
                if name != "n3":
                    expected += ["-signetlatticetripwire=160@tx:2,tx:3,tx:4"]
                    if mode:
                        expected += ["-signetstanding=300@tx:0@tx:2"]
                self.assertEqual(p.node_args(name, net), expected)
            self.assertFalse(any("standing" in arg for arg in p.node_args("n1", dict(net, rules=False))))
            self.assertFalse(any("standing" in arg for arg in p.cli_args("n1", net)))

    def test_setup_missing_environment(self):
        for mode in ("", "0", "1"):
            required = ("BIN", "SRC", "DIR", "WEB_TREE" if mode == "1" else "SITE")
            for missing in required:
                with self.subTest(mode=mode, missing=missing):
                    env = {"PRIVNET_M5": mode, "PRIVNET_H5": "300", "PRIVNET_WEB_TREE": "/web"}
                    if not mode:
                        env.pop("PRIVNET_M5")
                    if missing == "WEB_TREE":
                        env["PRIVNET_WEB_TREE"] = ""
                    with patch.dict(os.environ, env, clear=True), contextlib.ExitStack() as stack:
                        for name in ("BIN", "SRC", "SITE", "DIR"):
                            stack.enter_context(patch.object(p, name, "" if name == missing else "/present"))
                        with self.assertRaises(SystemExit) as error:
                            p.setup()
                    if mode == "1":
                        self.assertEqual(str(error.exception),
                                         "privnet: set PRIVNET_BIN, PRIVNET_SRC, PRIVNET_DIR and PRIVNET_WEB_TREE")
                    else:
                        self.assertEqual(str(error.exception),
                                         "privnet: set PRIVNET_BIN, PRIVNET_SRC, PRIVNET_SITE and PRIVNET_DIR")

    def test_heights(self):
        for value in ("179", "2001", "bad"):
            with patch.dict(os.environ, PRIVNET_H5=value), self.assertRaises(SystemExit):
                p.m5_height()
        for value in ("180", "2000", "300"):
            with patch.dict(os.environ, PRIVNET_H5=value):
                self.assertEqual(p.m5_height(), int(value))

    def test_mining_and_invalidation(self):
        height, addresses, seen = [10], iter(("new1", "new2", "new3")), []
        def cli(node, method, *args, **kwargs):
            if method == "getblockcount":
                return height[0]
            if method == "getnewaddress":
                self.assertEqual(kwargs["wallet"], "funds")
                return next(addresses)
            if method == "getblockhash":
                return "block11"
            if method == "invalidateblock":
                self.assertEqual(args, ("block11",))
                height[0] = 10
        def miner(args, **kwargs):
            seen.append(args)
            height[0] += 1
        with patch.object(p, "cli", side_effect=cli), patch.object(p.subprocess, "run", side_effect=miner), patch.object(p, "wait_synced") as wait:
            self.assertEqual(p.mine(2), 12)
            p.on_every_node("invalidateblock", 11)
            self.assertEqual(p.mine(1), 11)
            self.assertEqual([next(a for a in args if a.startswith("--address=")) for args in seen],
                             ["--address=new1", "--address=new2", "--address=new3"])
            wait.assert_called_with(self.net | {"invalidated": "block11"}, 11)
            self.assertTrue(all(f"--grind-cmd={p.UTIL} grind" in args for args in seen))
            seen.clear()
            self.assertEqual(p.mine(2, dict(self.net, m5=False)), 13)
            self.assertEqual([next(a for a in args if a.startswith("--address=")) for args in seen],
                             ["--address=fixed", "--address=fixed"])
            self.assertTrue(all(f"--grind-cmd={os.path.join(p.BIN, 'bitcoin-util')} grind" in args for args in seen))

    def test_grinder_environment(self):
        for override in (None, p.UTIL):
            env = dict(os.environ, PRIVNET_BIN=p.BIN)
            env.pop("PRIVNET_UTIL", None)
            if override is not None:
                env["PRIVNET_UTIL"] = override
            # Load the environment settings as a new command invocation would.
            with patch.dict(os.environ, env, clear=True):
                spec = importlib.util.spec_from_file_location("privnet_grinder", p.__file__)
                harness = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(harness)
                for m5 in (False, True):
                    with self.subTest(override=override, m5=m5):
                        expected = override if m5 and override is not None else os.path.join(p.BIN, "bitcoin-util")
                        with patch.object(harness, "cli", side_effect=[10, "new-address"]), \
                             patch.object(harness.subprocess, "run") as miner, \
                             patch.object(harness, "wait_synced"), patch.object(harness, "refresh_outputs"):
                            self.assertEqual(harness.mine(1, dict(self.net, m5=m5)), 11)
                        miner.assert_called_once()
                        self.assertIn(f"--grind-cmd={expected} grind", miner.call_args.args[0])

    def test_waits_for_same_block(self):
        hashes = iter(("a", "b", "a", "c", "c", "c"))
        def cli(node, method, **kwargs):
            return 300 if method == "getblockcount" else next(hashes)
        with patch.object(p, "cli", side_effect=cli) as calls, patch.object(p.time, "sleep") as sleep:
            p.wait_synced(self.net, 300)
            self.assertEqual(sum(call.args[1] == "getbestblockhash" for call in calls.call_args_list), 6)
            sleep.assert_called_once_with(0.1)

    def test_spend_metadata_after_reorg_and_remine(self):
        self.net["outputs"]["standing-0"].update(txid="spend", spent=True, height=300)
        with patch.object(p, "cli", return_value={"confirmations": 0}):
            p.refresh_outputs(self.net)
        self.assertFalse(p.network()["outputs"]["standing-0"]["spent"])
        self.assertIsNone(p.network()["outputs"]["standing-0"]["height"])
        with patch.object(p, "cli", side_effect=[{"confirmations": 1, "blockhash": "new"}, {"height": 302}]):
            p.refresh_outputs(self.net)
        self.assertTrue(p.network()["outputs"]["standing-0"]["spent"])
        self.assertEqual(p.network()["outputs"]["standing-0"]["height"], 302)

    def test_tripwire(self):
        def cli(node, method, *args, **kwargs):
            return {"gettxout": {}, "getnewaddress": "funds", "createrawtransaction": "raw",
                    "signrawtransactionwithwallet": {"complete": True, "hex": "signed"},
                    "sendrawtransaction": "spend"}[method]
        with patch.object(p, "cli", side_effect=cli), patch.object(p, "mine", return_value=301) as mine:
            self.assertEqual(p.tripwire("standing-0"), {"txid": "spend", "height": 301})
            mine.assert_called_once()
        self.assertEqual(p.network()["outputs"]["standing-0"], dict(outpoint="tx:0", spent=True, height=301, txid="spend"))
        with patch.object(p, "cli", return_value=None), self.assertRaises(SystemExit):
            p.tripwire("standing-0")
        p.save_network(dict(self.net, m5=False))
        with patch.object(p, "cli", side_effect=cli), patch.object(p, "mine", return_value=301), self.assertRaises(SystemExit):
            p.tripwire("standing-0")

    def tree(self):
        tree = self.root / "web"
        (tree / "wallet" / "node_modules").mkdir(parents=True)
        (tree / "ark0web" / "static").mkdir(parents=True)
        for name in ("wallet.js", "slh-worker.js", "other.js"):
            (tree / "ark0web" / "static" / name).write_text("old")
        return tree

    def builder(self, args, **kwargs):
        config = json.loads(Path(args[3]).read_text())
        self.assertEqual(config, dict(signet_challenge="51", h5=300, v2_first_height=160))
        self.assertEqual(args[:3], ["node", "build.mjs", "--test-network"])
        self.assertEqual(args[4], "--outdir")
        bundles = Path(args[5])
        self.assertEqual(list(bundles.iterdir()), [])
        (bundles / "wallet.js").write_text("new-wallet")
        (bundles / "slh-worker.js").write_text("new-worker")
        line = f"Test network: SHA-256 {hashlib.sha256(bytes.fromhex('51')).hexdigest()}, h5 300, v2_first_height 160\n"
        return subprocess.CompletedProcess(args, 0, line, "")

    def test_web_prepare(self):
        tree, out = self.tree(), self.root / "prepared"
        with patch.object(p.subprocess, "run", side_effect=self.builder):
            self.assertEqual(p.web_prepare(str(tree), str(out)), str(out))
        self.assertEqual((out / "ark0web/static/wallet.js").read_text(), "new-wallet")
        self.assertEqual((out / "ark0web/static/slh-worker.js").read_text(), "new-worker")
        self.assertEqual((out / "ark0web/static/other.js").read_text(), "old")
        self.assertFalse((out / "wallet/node_modules").exists())
        self.assertEqual(p.prepared_tree(str(out), self.net), str(out))
        self.assertFalse((out / ".privnet-incomplete").exists())
        with patch.object(p.subprocess, "run", side_effect=self.builder), self.assertRaises(SystemExit):
            p.web_prepare(str(tree), str(out))
        with self.assertRaises(SystemExit):
            p.prepared_tree(str(tree), self.net)
        (out / "ark0web/static/wallet.js").write_text("tampered")
        with self.assertRaises(SystemExit):
            p.prepared_tree(str(out), self.net)

    def test_failed_build(self):
        tree = self.tree()
        for kind in ("failed", "no-line", "no-bundles"):
            out = self.root / kind
            def build(args, **kwargs):
                result = self.builder(args, **kwargs)
                if kind == "failed":
                    return subprocess.CompletedProcess(args, 1, result.stdout, "build refused")
                if kind == "no-line":
                    result.stdout = ""
                if kind == "no-bundles":
                    for file in Path(args[5]).iterdir():
                        file.unlink()
                return result
            with patch.object(p.subprocess, "run", side_effect=build), self.assertRaises(SystemExit):
                p.web_prepare(str(tree), str(out))
            self.assertEqual((out / ".privnet-incomplete").read_text(), "Build incomplete\n")

    def test_setup(self):
        # Exercise setup's sequencing, persistence and named-output assignment without a node or miner.
        Path(p.path("network.json")).unlink()
        key = types.SimpleNamespace(generate=lambda _: None,
                                    get_pubkey=lambda: types.SimpleNamespace(get_bytes=lambda: bytes.fromhex("02" + "11" * 32)),
                                    get_bytes=lambda: b"x" * 32)
        modules = {"test_framework": types.ModuleType("test_framework"),
                   "test_framework.key": types.SimpleNamespace(ECKey=lambda: key),
                   "test_framework.wallet_util": types.SimpleNamespace(bytes_to_wif=lambda *args: "secret")}
        height, counter = [0], [0]
        def cli(node, *args, **kwargs):
            method = args[0]
            if method == "getnewaddress":
                counter[0] += 1
                return f"address{counter[0]}"
            if method == "getdescriptorinfo": return {"checksum": "sum"}
            if method == "importdescriptors": return [{"success": True}]
            if method == "-named" and args[1] == "send": return {"txid": "outputs"}
            if method == "getrawtransaction":
                return {"vout": [{"n": i, "scriptPubKey": {"address": f"address{i+2}"}} for i in range(5)]}
            if method == "getblockcount": return height[0]
            if method == "getconnectioncount": return 1
        def mine(count, net):
            self.assertGreaterEqual(count, 0)
            height[0] += count
            return height[0]
        def spend(name):
            self.assertGreaterEqual(height[0], 130 if name == "m3-drill" else 160)
            height[0] += 1
            net = p.network()
            net["outputs"][name].update(spent=True, height=height[0])
            p.save_network(net)
        def prepare(tree, out, net):
            self.assertEqual(tree, "input-web")
            self.assertEqual(height[0], 290)
            return out
        with patch.dict(sys.modules, modules), patch.dict(os.environ, PRIVNET_M5="1", PRIVNET_H5="300", PRIVNET_WEB_TREE="input-web", PRIVNET_UTIL=p.UTIL), patch.object(p, "cli", side_effect=cli), patch.object(p, "mine", side_effect=mine), patch.object(p, "tripwire", side_effect=spend), patch.object(p, "start_nodes"), patch.object(p, "stop_nodes"), patch.object(p, "start_gate"), patch.object(p, "start_sites") as sites, patch.object(p, "web_prepare", side_effect=prepare), contextlib.redirect_stdout(io.StringIO()):
            p.setup()
        net = p.network()
        self.assertTrue(net["m5"])
        self.assertEqual(net["mode"], "m5")
        self.assertEqual((net["h5"], net["v2_first_height"]), (300, 160))
        self.assertEqual(net["heights"]["p2mr_standing"], 300)
        self.assertEqual(net["binary_sha256"],
                         {"bitcoind": hashlib.sha256(b"bitcoind").hexdigest(),
                          "bitcoin-cli": hashlib.sha256(b"bitcoin-cli").hexdigest(),
                          "bitcoin-util": hashlib.sha256(b"util").hexdigest()})
        self.assertEqual(net["sites"], {site: p.path("site") for site in "ABC"})
        sites.assert_called_once_with(net)
        for name, outpoint, spent in (("standing-0", "outputs:0", False), ("standing-1", "outputs:2", False),
                                     ("m3-drill", "outputs:1", True), ("lattice-drill", "outputs:4", os.environ.get("PRIVNET_LATTICE_DRILL") != "keep")):
            self.assertEqual(net["outputs"][name]["outpoint"], outpoint)
            self.assertEqual(net["outputs"][name]["spent"], spent)
        self.assertEqual(height[0], 290)

    def test_setup_keep(self):
        with patch.dict(os.environ, PRIVNET_LATTICE_DRILL="keep"):
            self.test_setup()

    def test_sites_use_recorded_tree(self):
        self.net["sites"] = {site: "/prepared/" + site for site in "ABC"}
        p.save_network(self.net)
        with patch.object(p.subprocess, "Popen") as popen, patch.object(p.urllib.request, "urlopen"), patch.object(p, "prepared_tree", return_value="/replacement"), patch.object(p, "stop_sites"), patch("socket.socket") as socket:
            popen.return_value.pid = 123
            socket.return_value.__enter__.return_value.connect_ex.return_value = 1
            p.start_sites(self.net)
            self.assertEqual(popen.call_count, 3)
            for site, call in zip("ABC", popen.call_args_list):
                self.assertIn(repr("/prepared/" + site), call.args[0][3])
                self.assertEqual(call.kwargs["env"]["PYTHONPATH"], "/prepared/" + site)
            popen.reset_mock()
            p.site_restart("A", "/replacement")
            self.assertEqual(p.network()["sites"]["A"], "/replacement")
            popen.assert_called_once()
            self.assertIn(repr("/replacement"), popen.call_args.args[0][3])

    def test_m4_sites_ignore_prepared_tree_metadata(self):
        net = dict(self.net, m5=False, sites={site: "/unexpected/" + site for site in "ABC"})
        with patch.object(p.subprocess, "Popen") as popen, patch.object(p.urllib.request, "urlopen"):
            popen.return_value.pid = 123
            p.start_sites(net)
        self.assertEqual(popen.call_count, 3)
        for site, call in zip("ABC", popen.call_args_list):
            self.assertEqual(call.args[0], [sys.executable, "-I", "-c",
                             f"import sys; sys.path.insert(0, {p.SITE!r}); "
                             "from ark0web import wallet; wallet.main()"])
            self.assertEqual(call.kwargs["env"]["PYTHONPATH"], p.SITE)
            self.assertEqual(Path(p.path(f"site-{site}.pid")).read_text(), "123")
            self.assertEqual(Path(p.path(f"site-{site}.log")).read_bytes(), b"")

    def test_m4_stop_leaves_gate_files_alone(self):
        net = dict(self.net, m5=False)
        p.save_network(net)
        Path(p.path("gate.pid")).write_text("123")
        Path(p.path("gate.log")).write_bytes(b"existing log\n")
        events = []
        with patch.object(sys, "argv", ["privnet.py", "stop"]), \
             patch.object(p, "stop_sites", side_effect=lambda: events.append("sites")), \
             patch.object(p, "stop_nodes", side_effect=lambda value: events.append(("nodes", value))), \
             patch.object(p.os, "kill") as kill, contextlib.redirect_stdout(io.StringIO()) as output:
            p.main()
        self.assertEqual(events, ["sites", ("nodes", net)])
        kill.assert_not_called()
        self.assertEqual(Path(p.path("gate.pid")).read_text(), "123")
        self.assertEqual(Path(p.path("gate.log")).read_bytes(), b"existing log\n")
        self.assertEqual(output.getvalue(), "")

    def test_m5_stop_still_stops_gate(self):
        events = []
        with patch.object(sys, "argv", ["privnet.py", "stop"]), \
             patch.object(p, "stop_sites", side_effect=lambda: events.append("sites")), \
             patch.object(p, "stop_gate", side_effect=lambda: events.append("gate")), \
             patch.object(p, "stop_nodes", side_effect=lambda net: events.append("nodes")):
            p.main()
        self.assertEqual(events, ["sites", "gate", "nodes"])

    def test_original_usage_errors(self):
        for argv in (["privnet.py"], ["privnet.py", "unknown-command"]):
            with self.subTest(argv=argv), patch.object(sys, "argv", argv), \
                 patch.object(p, "network") as network, self.assertRaises(SystemExit) as error:
                p.main()
            self.assertEqual(str(error.exception), "privnet: " + p.__doc__)
            network.assert_not_called()

    def test_site_environment(self):
        self.net["sites"] = {site: "/prepared/" + site for site in "ABC"}
        for site, (node, port) in p.SITES.items():
            env = p.site_env(site, self.net)
            self.assertEqual(env["PYTHONPATH"], "/prepared/" + site)
            self.assertEqual(env["ARK0_RPC_URL"], f"http://127.0.0.1:{p.GATE_RPC if site == 'A' else p.NODES[node]}/")
            old = p.site_env(site, dict(self.net, m5=False))
            self.assertEqual(old["ARK0_RPC_URL"], f"http://127.0.0.1:{p.NODES[node]}/")
            self.assertEqual(old["PYTHONPATH"], p.SITE)


    def test_m5_wallet_configs_describe_both_standing_groups(self):
        self.net["heights"] = {"p2mr": 1, "p2mr_standing": self.net["h5"]}
        p.write_wallet_configs(self.net)
        for suffix in ("ab", "ac"):
            config = json.loads(Path(p.path(f"wallet-{suffix}.json")).read_text())
            self.assertEqual(config["heights"], self.net["heights"])
            self.assertEqual(config["standing_tripwires"], {"ec": ["tx:0"], "mldsa": ["tx:2"]})
            self.assertEqual(config["v2_first_height"], self.net["v2_first_height"])
            self.assertEqual(config["lattice_tripwires"], self.net["lattice_tripwires"])
            self.assertEqual(config["signet_challenge"], self.net["challenge"])
            self.assertEqual(config["api_bases"], ["http://127.0.0.1:18501",
                                                   f"http://127.0.0.1:{p.SITES[suffix[-1].upper()][1]}"])

    def test_m4_wallet_configs_keep_the_original_shape(self):
        net = dict(self.net, m5=False, heights={"p2mr": 1})
        p.write_wallet_configs(net)
        for suffix, port in (("ab", 18502), ("ac", 18503)):
            config = json.loads(Path(p.path(f"wallet-{suffix}.json")).read_text())
            self.assertEqual(config, {"api_bases": ["http://127.0.0.1:18501", f"http://127.0.0.1:{port}"],
                                      "signet_challenge": net["challenge"], "heights": net["heights"],
                                      "lattice_tripwires": net["lattice_tripwires"],
                                      "pqblock": {"height": 1_000_000, "key": None}})

    def test_m5_setup_records_deployed_limits(self):
        with patch.dict(os.environ, PRIVNET_DEPLOYED_LIMITS="1"):
            self.test_setup()
        self.assertIs(p.network()["deployed_limits"], True)

    def test_m4_setup_refuses_deployed_limits(self):
        Path(p.path("network.json")).unlink()
        with patch.dict(os.environ, PRIVNET_M5="0", PRIVNET_DEPLOYED_LIMITS="1"):
            with self.assertRaisesRegex(SystemExit, "PRIVNET_DEPLOYED_LIMITS=1 requires M5"):
                p.setup()
        self.assertFalse(Path(p.path("network.json")).exists())

    def test_site_limits_follow_the_recorded_setting(self):
        self.net["sites"] = {site: "/prepared/" + site for site in "ABC"}
        rates = {"RATE_PER_SECOND": "1000", "RATE_BURST": "10000",
                 "FRESH_STATE_PER_SECOND": "1000", "FRESH_STATE_BURST": "10000"}
        with patch.dict(os.environ, {name: "1" for name in rates}):
            for site in "ABC":
                deployed = p.site_env(site, dict(self.net, deployed_limits=True))
                raised = p.site_env(site, self.net)
                self.assertTrue(rates.keys().isdisjoint(deployed))
                self.assertEqual({name: raised[name] for name in rates}, rates)

    def test_site_commands_touch_only_the_selected_site(self):
        for mode in (False, True):
            net = dict(self.net, m5=mode, sites={site: "/prepared/" + site for site in "ABC"})
            p.save_network(net)
            for site, pid in zip("ABC", (100, 101, 102)):
                Path(p.path(f"site-{site}.pid")).write_text(str(pid))
            with patch.object(sys, "argv", ["privnet.py", "site-stop", "B"]), patch.object(p.os, "kill") as kill:
                p.main()
            kill.assert_called_once_with(101, 15)
            self.assertFalse(Path(p.path("site-B.pid")).exists())
            with patch.object(sys, "argv", ["privnet.py", "site-start", "B"]), \
                 patch.object(p.subprocess, "Popen") as popen, patch.object(p.urllib.request, "urlopen") as request:
                popen.return_value.pid = 103
                p.main()
            popen.assert_called_once()
            request.assert_called_once_with("http://127.0.0.1:18502/api/state", timeout=5)
            for site, pid in zip("ABC", (100, 103, 102)):
                self.assertEqual(Path(p.path(f"site-{site}.pid")).read_text(), str(pid))

    def test_site_commands_require_privnet_dir(self):
        for command in ("site-stop", "site-start"):
            with self.subTest(command=command), patch.object(sys, "argv", ["privnet.py", command, "B"]), \
                 patch.object(p, "DIR", ""), patch.object(p, "path") as path, \
                 patch.object(p.os, "kill") as kill, patch.object(p.subprocess, "Popen") as popen:
                with self.assertRaisesRegex(SystemExit, "set PRIVNET_DIR"):
                    p.main()
                path.assert_not_called()
                kill.assert_not_called()
                popen.assert_not_called()

    def test_site_commands_require_a_network_file(self):
        Path(p.path("network.json")).unlink()
        Path(p.path("site-B.pid")).write_bytes(b"101")
        Path(p.path("site-B.log")).write_bytes(b"old log")
        Path(p.path("rpc-password")).write_bytes(b"old password")
        for unrelated in (False, True):
            if unrelated:
                Path(p.path("network.json")).write_bytes(b"{}")
            before = {f.name: f.read_bytes() for f in Path(p.DIR).iterdir()}
            for command in ("site-stop", "site-start"):
                with self.subTest(command=command, unrelated=unrelated), \
                     patch.object(sys, "argv", ["privnet.py", command, "B"]), \
                     patch.object(p.os, "kill") as kill, patch.object(p.subprocess, "Popen") as popen:
                    with self.assertRaisesRegex(SystemExit, "does not have a privnet network.json"):
                        p.main()
                    kill.assert_not_called()
                    popen.assert_not_called()
                    self.assertEqual({f.name: f.read_bytes() for f in Path(p.DIR).iterdir()}, before)

    def test_site_start_refuses_a_running_site(self):
        net = dict(self.net, sites={site: "/prepared/" + site for site in "ABC"})
        p.save_network(net)
        Path(p.path("site-B.pid")).write_bytes(b"101")
        before = {f.name: f.read_bytes() for f in Path(p.DIR).iterdir()}
        with patch.object(sys, "argv", ["privnet.py", "site-start", "B"]), \
             patch.object(p.os, "kill") as kill, patch.object(p.subprocess, "Popen") as popen, \
             patch.object(p.urllib.request, "urlopen") as request:
            with self.assertRaisesRegex(SystemExit, "site B is already running; stop it first"):
                p.main()
        kill.assert_called_once_with(101, 0)
        popen.assert_not_called()
        request.assert_not_called()
        self.assertEqual({f.name: f.read_bytes() for f in Path(p.DIR).iterdir()}, before)

    def test_standing_fallback_reads_and_removes_the_selected_wallet_probe(self):
        wallet = "wallet-m9"
        probe = {"txid": "held", "hex": "probe-hex"}
        created_probe = Path(p.path("wallet-created", "held-probe.json"))
        created_probe.parent.mkdir()
        created_probe.write_text("created wallet probe")
        selected_probe = Path(p.path(wallet, "held-probe.json"))
        selected_probe.parent.mkdir()
        coin = {"txid": "funding", "vout": 0, "sats": 300_000}
        held_input = {"template": checks.E4, "signature": "schnorr", "coin": coin}
        plan = {"inputs": 1, "left": 1, "v2": {"inputs": [held_input], "fallback_size": 100_000}}
        rebuilt = dict(plan, size=100_000, v2={"inputs": [dict(held_input, signature=checks.ML)],
                                              "fallback_size": 100_000})
        answer = {"plan": plan, "send": {"ok": {"txid": probe["txid"], "result": {"kind": "rejected"},
                                               "rebuild_error": None, "rebuilt": rebuilt}}, "rebuilt_send": {}}

        def wallet_step(name, label, *, wallet, signal=None, **args):
            self.assertEqual(wallet, "wallet-m9")
            if name == "v2_address":
                return {"address": {"ok": {"address": "receiving", "template": checks.E4}}}
            self.assertEqual(name, "held")
            selected_probe.write_text(json.dumps(probe))
            Path(signal, "held-ready").write_text("signed\n")
            return answer

        facts = {}
        with patch.object(checks, "step", side_effect=wallet_step), \
             patch.object(checks, "m5_fund", return_value=[coin]), patch.object(checks, "m5_mine_payments"), \
             patch.object(checks, "node_address", return_value="destination"), \
             patch.object(checks, "check_probe") as check_probe, patch.object(checks, "standing_states"), \
             patch.object(checks, "tip", return_value=300), \
             patch.object(p, "tripwire", return_value={"height": 301, "txid": "tripwire"}), \
             patch.object(checks, "m5_confirmed"), patch.object(checks, "m5_tip"), \
             patch.object(checks, "m5_confirm", return_value={"vin": [coin]}), \
             patch.object(checks, "cli", return_value=(1, "", "")):
            checks.standing_fallback(self.net, facts, "fallback", "standing-0", "schnorr", checks.ML, wallet=wallet)
        check_probe.assert_any_call(facts, "fallback-accepted-before", probe, True)
        check_probe.assert_any_call(facts, "fallback-refused-after", probe, False)
        self.assertFalse(selected_probe.exists())
        self.assertEqual(created_probe.read_text(), "created wallet probe")


class Checks(unittest.TestCase):
    def test_m5_confirm_requires_the_planned_payment_output(self):
        send = {"ok": {"txid": "payment", "result": {"kind": "sent", "txid": "payment"}}}
        plan = {"send": 100_000}
        for address, value, matches in (("destination", 0.001, True), ("other", 0.001, False),
                                        ("destination", 0.002, False)):
            tx = {"confirmations": 1, "vout": [{"scriptPubKey": {"address": address}, "value": value}]}
            with self.subTest(address=address, value=value), patch.object(checks, "tip", return_value=300), \
                 patch.object(checks, "mine", return_value=301), patch.object(checks, "cli", return_value=tx):
                if matches:
                    self.assertEqual(checks.m5_confirm({}, "send", send, "destination", plan), tx)
                else:
                    with self.assertRaisesRegex(ValueError, "must pay 100000 sats to destination"):
                        checks.m5_confirm({}, "send", send, "destination", plan)

    def test_check_leaves_refuses_an_unknown_template_with_a_null_signature(self):
        known = {"template": checks.C0, "signature": checks.ML}
        plan = {"inputs": 1, "v2": {"inputs": [known]}}
        leaves = {checks.C0: checks.ML}
        self.assertEqual(checks.check_leaves(plan, leaves), [known])
        unknown = dict(known, template="unknown", signature=None)
        rejected = {"inputs": 1, "v2": {"inputs": [unknown]}}
        with self.assertRaisesRegex(ValueError, "unexpected input leaf"):
            checks.check_leaves(rejected, leaves)

    def test_check_leaves_refuses_the_wrong_leaf(self):
        correct = {"template": checks.C0, "signature": checks.ML}
        plan = {"inputs": 1, "v2": {"inputs": [correct]}}
        leaves = {checks.C0: checks.ML}
        self.assertEqual(checks.check_leaves(plan, leaves), [correct])
        wrong = dict(correct, signature=checks.SLH)
        rejected = {"inputs": 1, "v2": {"inputs": [wrong]}}
        with self.assertRaisesRegex(ValueError, "unexpected input leaf"):
            checks.check_leaves(rejected, leaves)

    def test_checks_refuse_a_missing_input(self):
        c0 = {"template": checks.C0, "signature": checks.ML}
        e4 = {"template": checks.E4, "signature": "schnorr"}
        plan = {"inputs": 2, "v2": {"inputs": [c0, e4]}}
        leaves = {checks.C0: checks.ML, checks.E4: "schnorr"}
        self.assertEqual(checks.check_leaves(plan, leaves), [c0, e4])
        checks.require_input(plan, checks.E4, "schnorr")
        short = dict(plan, v2={"inputs": [c0]})
        with self.assertRaisesRegex(ValueError, "plan must list all its inputs"):
            checks.check_leaves(short, leaves)
        with self.assertRaisesRegex(ValueError, "expected an input of e4-hybrid3 through schnorr"):
            checks.require_input(dict(short, inputs=1), checks.E4, "schnorr")

    def test_m8_requires_exactly_coins_changed_after_the_rebuild(self):
        planned_input = {"template": checks.E4, "signature": checks.ML}
        plan = {"inputs": 1, "v2": {"inputs": [planned_input]}}
        for answer in ({"error": "coins_changed"}, {"ok": plan}, {"error": "v2_scan_needed"},
                       {"error": "coins_changed", "extra": True}):
            facts = {}
            with self.subTest(answer=answer), patch.object(checks, "standing_fallback") as fallback, \
                 patch.object(checks, "node_address", return_value="destination"), \
                 patch.object(checks, "step", return_value=answer) as step:
                if answer == {"error": "coins_changed"}:
                    checks.m8({}, facts)
                else:
                    with self.assertRaisesRegex(ValueError, "m8-later-plan: expected coins_changed"):
                        checks.m8({}, facts)
            fallback.assert_called_once_with({}, facts, "m8", "standing-0", "schnorr", checks.ML)
            step.assert_called_once_with("plan", "m8-later-plan", v2=True, amount="all", to="destination")
            self.assertEqual(facts["m8-later-plan"], answer)

    def test_all_uses_the_networks_mode_and_order(self):
        for m5 in (False, True):
            called = []
            m4_table = {name: lambda name=name: called.append(name) for name in checks.CHECKS}
            m5_table = {name: lambda net, facts, name=name: called.append(name) for name in checks.M5_CHECKS}
            with patch.object(checks, "WALLET_SRC", "/wallet"), patch.object(p, "network", return_value={"m5": m5}), \
                 patch.object(sys, "argv", ["checks.py", "all"]), patch.object(checks, "CHECKS", m4_table), \
                 patch.object(checks, "M5_CHECKS", m5_table), patch.object(checks, "record"), \
                 patch.object(checks, "evidence", return_value=object()), patch.object(checks.os.path, "exists", return_value=False):
                checks.main()
            self.assertEqual(called, list(m5_table if m5 else m4_table))

    def test_checks_of_the_other_mode_fail_before_any_step(self):
        for m5, names in ((False, ["1", "m1"]), (True, ["m1", "1"])):
            with patch.object(checks, "WALLET_SRC", "/wallet"), patch.object(p, "network", return_value={"m5": m5}), \
                 patch.object(sys, "argv", ["checks.py", *names]), patch.object(checks, "evidence") as evidence, \
                 patch.object(checks, "step") as step, self.assertRaisesRegex(SystemExit, "not available"):
                checks.main()
            evidence.assert_not_called()
            step.assert_not_called()

    def test_wait_sites_paces_each_site_with_deployed_limits(self):
        elapsed = [0]
        calls = {18501: [], 18502: []}

        def reply(args, **kwargs):
            port = int(args[-1].split(":")[-1].split("/")[0])
            calls[port].append(elapsed[0])
            height = 300 if elapsed[0] >= 2 else 299
            return types.SimpleNamespace(stdout=json.dumps({"blocks": height}) + "\n200")

        def sleep(seconds):
            elapsed[0] += seconds

        with patch.object(checks.subprocess, "run", side_effect=reply), \
             patch.object(checks.time, "monotonic", side_effect=lambda: elapsed[0]), \
             patch.object(checks.time, "sleep", side_effect=sleep):
            checks.wait_sites(300, deployed_limits=True)
        self.assertEqual(calls, {18501: [0, 1, 2], 18502: [0, 1, 2]})


class OldCoins(unittest.TestCase):
    def setUp(self):
        self.scan = {"success": True, "height": 300,
                     "unspents": [{"txid": "funding", "vout": 0, "amount": 0.003, "scriptPubKey": "fixed-script"}]}
        self.script = {"scriptPubKey": "fixed-script"}
        self.account = {"kind": "schnorr", "address": "fixed", "complete": False, "coins": 1, "spendable": 300_000}
        self.pq2 = {"complete": False, "addresses": [
            {"coins": [{"txid": "funding", "vout": 1, "sats": 300_000, "height": 300}]}]}
        self.view = {"chain": {"tip": 300}, "accounts": [self.account], "pq2": self.pq2}

    def test_old_coins_accepts_incomplete_views_when_allowed(self):
        facts = {}
        with patch.object(checks, "cli", side_effect=[self.scan, self.script]):
            self.assertEqual(checks.old_coins(facts, "fixed", self.view, require_complete=False),
                             ({"schnorr": ("fixed", {("funding", 0): 300_000})}, {("funding", 1): 300_000}))
        self.assertEqual(facts, {"fixed": self.scan})

    def test_old_coins_checks_count_and_balance_even_when_incomplete(self):
        for field, value in (("coins", 2), ("spendable", 299_999)):
            view = dict(self.view, accounts=[dict(self.account, **{field: value})])
            with self.subTest(field=field), patch.object(checks, "cli", side_effect=[self.scan, self.script]):
                with self.assertRaisesRegex(ValueError, "fixed account schnorr differs from the node inventory"):
                    checks.old_coins({}, "fixed", view, require_complete=False)

    def test_old_coins_requires_complete_views_by_default(self):
        for fixed_complete, pq2_complete, error in (
                (False, True, "fixed account schnorr differs from the node inventory"),
                (True, False, "incomplete pq2 view")):
            view = dict(self.view, accounts=[dict(self.account, complete=fixed_complete)],
                        pq2=dict(self.pq2, complete=pq2_complete))
            with self.subTest(fixed_complete=fixed_complete), \
                 patch.object(checks, "cli", side_effect=[self.scan, self.script]):
                with self.assertRaisesRegex(ValueError, error):
                    checks.old_coins({}, "fixed", view)


if __name__ == "__main__":
    unittest.main()
