#!/usr/bin/env python3
"""A private signet for the privnet build of the desktop wallet (see README.md).

Three nodes of the verified ark0-node-m4tb release on one machine: n1 and n2 run the M4 rules (the lattice
tripwire included), n3 runs without -signetlatticetripwire, as a source that has not upgraded. Each has a
copy of the site's wallet API in front of it (A, B and C). Blocks are signed with a key the harness holds
(a 1-of-1 multisig challenge, as on Ark-0) and made by contrib/signet/miner of the matching source tree.

    privnet.py setup                 make the chain: coins, tripwires, the M4 heights; start everything
    privnet.py start | stop          the nodes and the sites
    privnet.py site-stop SITE        stop site A, B or C
    privnet.py site-start SITE       start site A, B or C and wait for its answer
    privnet.py mine N                N blocks
    privnet.py pay ADDRESS BTC       a payment from the nodes' wallet (not mined)
    privnet.py drill                 spend the drill lattice tripwire (not mined)
    privnet.py invalidate HEIGHT     invalidateblock at HEIGHT on every node
    privnet.py reconsider HEIGHT     reconsiderblock at HEIGHT on every node
    privnet.py cli NODE ARGS...      bitcoin-cli on n1, n2 or n3
    privnet.py info                  the network file

Environment: PRIVNET_BIN (the release's bin/), PRIVNET_SRC (Bitcoin Core v31.1 with the release's patch
series applied: contrib/signet/miner and test/functional/test_framework), PRIVNET_SITE (the site's web/
directory), PRIVNET_DIR (a new, empty working directory).
"""
import hashlib
import shutil
import tempfile
import json
import os
import subprocess
import sys
import time
import urllib.request

BIN = os.environ.get("PRIVNET_BIN", "")
SRC = os.environ.get("PRIVNET_SRC", "")
SITE = os.environ.get("PRIVNET_SITE", "")
DIR = os.environ.get("PRIVNET_DIR", "")
UTIL = os.environ.get("PRIVNET_UTIL", os.path.join(BIN, "bitcoin-util"))
GATE_RPC, GATE_CONTROL = 18941, 18942

# Heights: everything active from the chain's start but the rules the checks are about, which come once the
# tripwire outputs exist (coinbase outputs mature after 100 blocks).
MLDSA44, TRIPWIRE, SLHDSA128S, H4T = 120, 130, 140, 160
MARGIN = 6
NODES = {"n1": 18911, "n2": 18921, "n3": 18931}  # RPC port; P2P is one above
SITES = {"A": ("n1", 18501), "B": ("n2", 18502), "C": ("n3", 18503)}
RPC_USER, RPC_PASSWORD = "wallet", "privnet-wallet-rpc"
# Block times: a fixed step from a base before the setup, so that every block is past the median time and none
# is in the future.
STEP = 5


def die(message):
    sys.exit(f"privnet: {message}")


def path(*parts):
    return os.path.join(DIR, *parts)


def network():
    with open(path("network.json")) as f:
        return json.load(f)


def save_network(net):
    with open(path("network.json.tmp"), "w") as f:
        json.dump(net, f, indent=2)
    os.replace(path("network.json.tmp"), path("network.json"))


def node_args(name, net):
    args = [f"-datadir={path(name)}", "-signet", f"-signetchallenge={net['challenge']}", f"-rpcport={NODES[name]}",
            f"-port={NODES[name] + 1}", "-bind=127.0.0.1", f"-rpcuser={RPC_USER}", f"-rpcpassword={RPC_PASSWORD}",
            "-txindex=1", "-txospenderindex=1", "-blockfilterindex=1", "-fallbackfee=0.0002", "-dnsseed=0",
            "-fixedseeds=0", "-listenonion=0", "-debug=net"]
    args += [f"-addnode=127.0.0.1:{NODES[other] + 1}" for other in NODES if other != name]
    if net.get("rules"):
        args += [f"-signetmldsa44={MLDSA44}", f"-signettripwire={TRIPWIRE}@{','.join(net['tripwires'])}",
                 f"-signetslhdsa128s={SLHDSA128S}"]
        if name != "n3":
            args.append(f"-signetlatticetripwire={H4T}@{','.join(net['lattice_tripwires'])}")
    if net.get("m5") and net.get("rules") and name != "n3":
        args.append(f"-signetstanding={net['h5']}@{net['outputs']['standing-0']['outpoint']}@{net['outputs']['standing-1']['outpoint']}")
    return args


def cli_args(name, net, wallet=None):
    args = [os.path.join(BIN, "bitcoin-cli"), f"-datadir={path(name)}", "-signet", f"-signetchallenge={net['challenge']}",
            f"-rpcport={NODES[name]}", f"-rpcuser={RPC_USER}", f"-rpcpassword={RPC_PASSWORD}"]
    return args + ([f"-rpcwallet={wallet}"] if wallet else [])


def cli(name, *args, wallet=None, net=None, check=True):
    out = subprocess.run(cli_args(name, net or network(), wallet) + [str(a) for a in args], capture_output=True, text=True)
    if check and out.returncode != 0:
        die(f"{name} {' '.join(map(str, args))}: {out.stderr.strip()}")
    text = out.stdout.strip()
    try:
        return json.loads(text)
    except ValueError:
        return text if check else (out.returncode, text or out.stderr.strip())


def start_nodes(net):
    for name in NODES:
        os.makedirs(path(name), exist_ok=True)
        subprocess.run([os.path.join(BIN, "bitcoind")] + node_args(name, net) + ["-daemonwait"], check=True,
                       stdout=subprocess.DEVNULL)
    # -daemonwait returns once a node has started; the wallets of n1 load again with it.
    for wallet in ("funds", "signer", "drill"):
        cli("n1", "loadwallet", wallet, net=net, check=False)


def stop_nodes(net):
    for name in NODES:
        cli(name, "stop", net=net, check=False)
    for name in NODES:
        for _ in range(600):
            if not os.path.exists(path(name, "signet", "bitcoind.pid")):
                break
            time.sleep(0.1)
        else:
            die(f"{name} did not stop")


def site_env(site, net):
    node, port = SITES[site]
    with open(path("rpc-password"), "w") as f:
        f.write(RPC_PASSWORD + "\n")
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG")}
    env.update({"ARK0_RPC_URL": f"http://127.0.0.1:{NODES[node]}/", "ARK0_RPC_USER": RPC_USER,
                "ARK0_RPC_PASSWORD_FILE": path("rpc-password"), "WALLET_LISTEN": f"127.0.0.1:{port}",
                "WALLET_ORIGIN": f"http://127.0.0.1:{port}", "PYTHONPATH": SITE, "PYTHONDONTWRITEBYTECODE": "1"})
    if not net.get("deployed_limits"):
        # A private network asks far more often than a visitor: no per-visitor limits that matter.
        env.update(RATE_PER_SECOND="1000", RATE_BURST="10000",
                   FRESH_STATE_PER_SECOND="1000", FRESH_STATE_BURST="10000")
    if net.get("m5"):
        env["PYTHONPATH"] = net["sites"][site]
        if site == "A":
            env["ARK0_RPC_URL"] = f"http://127.0.0.1:{GATE_RPC}/"
    return env


def start_sites(net, selected=None, *, require_stopped=False):
    for site, (_, port) in SITES.items():
        if selected is not None and site != selected:
            continue
        pid_file = path(f"site-{site}.pid")
        if require_stopped:
            try:
                with open(pid_file) as f:
                    pid = int(f.read())
                os.kill(pid, 0)
            except (FileNotFoundError, ProcessLookupError):
                pass
            else:
                die(f"site {site} is already running; stop it first")
        tree = net.get("sites", {}).get(site, SITE) if net.get("m5") else SITE
        log = open(path(f"site-{site}.log"), "ab")
        proc = subprocess.Popen([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {tree!r}); "
                                 "from ark0web import wallet; wallet.main()"],
                                env=site_env(site, net), stdout=log, stderr=log, cwd=DIR, start_new_session=True)
        with open(pid_file, "w") as f:
            f.write(str(proc.pid))
    for site, (_, port) in SITES.items():
        if selected is not None and site != selected:
            continue
        deployed = net.get("deployed_limits")
        deadline = time.monotonic() + 60 if deployed else None
        for _ in range(60 if deployed else 100):
            remaining = deadline - time.monotonic() if deployed else 5
            if remaining <= 0:
                die(f"site {site} did not answer; see {path(f'site-{site}.log')}")
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=min(5, remaining)).read()
                break
            except OSError:
                time.sleep(min(1, max(0, deadline - time.monotonic())) if deployed else 0.2)
        else:
            die(f"site {site} did not answer; see {path(f'site-{site}.log')}")


def stop_sites(selected=None):
    for site in SITES:
        if selected is not None and site != selected:
            continue
        pid_file = path(f"site-{site}.pid")
        if os.path.exists(pid_file):
            with open(pid_file) as f:
                pid = int(f.read())
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            os.remove(pid_file)


def wait_synced(net, height):
    for _ in range(600):
        if all(cli(n, "getblockcount", net=net) == height for n in NODES):
            if net.get("m5") and len({cli(n, "getbestblockhash", net=net) for n in NODES}) != 1:
                time.sleep(0.1)
                continue
            return
        time.sleep(0.1)
    die(f"the nodes did not reach {height}: " + ", ".join(f"{n} {cli(n, 'getblockcount', net=net)}" for n in NODES))


def mine(count, net=None):
    net = net or network()
    miner = os.path.join(SRC, "contrib", "signet", "miner")
    grinder = UTIL if net.get("m5") else os.path.join(BIN, "bitcoin-util")
    grind = f"{grinder} grind"
    command = " ".join(cli_args("n1", net, "signer"))
    height = cli("n1", "getblockcount", net=net)
    for _ in range(count):
        height += 1
        address = cli("n1", "getnewaddress", wallet="funds", net=net) if net.get("m5") else net["coinbase_address"]
        subprocess.run([sys.executable, miner, f"--cli={command}", "--quiet", "generate", f"--grind-cmd={grind}",
                        f"--address={address}", "--min-nbits", f"--set-block-time={net['time_base'] + height * STEP}"],
                       check=True)
    wait_synced(net, height)
    refresh_outputs(net)
    return height


def setup():
    m5 = os.environ.get("PRIVNET_M5") == "1"
    deployed = os.environ.get("PRIVNET_DEPLOYED_LIMITS") == "1"
    if deployed and not m5:
        die("PRIVNET_DEPLOYED_LIMITS=1 requires M5")
    h5 = m5_height() if m5 else None
    web_tree = os.environ.get("PRIVNET_WEB_TREE", "")
    if not all((BIN, SRC, web_tree if m5 else SITE, DIR)):
        if m5:
            die("set PRIVNET_BIN, PRIVNET_SRC, PRIVNET_DIR and PRIVNET_WEB_TREE")
        die("set PRIVNET_BIN, PRIVNET_SRC, PRIVNET_SITE and PRIVNET_DIR")
    if os.path.exists(path("network.json")):
        die(f"{DIR} has a network already")
    os.makedirs(DIR, exist_ok=True)
    sys.path.insert(0, os.path.join(SRC, "test", "functional"))
    from test_framework.key import ECKey
    from test_framework.wallet_util import bytes_to_wif
    key = ECKey()
    key.generate(True)
    pubkey = key.get_pubkey().get_bytes().hex()
    # The block signing key's challenge, a 1-of-1 multisig as Ark-0's.
    net = {"challenge": f"5121{pubkey}51ae", "signing_key_wif": bytes_to_wif(key.get_bytes(), True),
           "time_base": int(time.time()) - 4 * 3600, "rules": False,
           "heights": {"p2mr": 1, "mldsa44": MLDSA44, "tripwire": TRIPWIRE, "slhdsa128s": SLHDSA128S,
                       "p2mr_lattice_tripwire": H4T}}
    save_network(net)
    if m5:
        net.update(m5=True, mode="m5", h5=h5, v2_first_height=H4T,
                   binary_sha256={name: sha256_file(filename) for name, filename in
                                  (("bitcoind", os.path.join(BIN, "bitcoind")),
                                   ("bitcoin-cli", os.path.join(BIN, "bitcoin-cli")),
                                   ("bitcoin-util", UTIL))})
        net["heights"]["p2mr_standing"] = h5
        if deployed:
            net["deployed_limits"] = True
        save_network(net)
    # 1. The chain's start, without the rules that need the tripwire outputs.
    start_nodes(net)
    cli("n1", "-named", "createwallet", "wallet_name=signer", "blank=true", net=net)
    desc = f"multi(1,{net['signing_key_wif']})"
    checksum = cli("n1", "getdescriptorinfo", desc, net=net)["checksum"]
    result = cli("n1", "importdescriptors", json.dumps([{"desc": f"{desc}#{checksum}", "timestamp": "now"}]), wallet="signer", net=net)
    if not all(r["success"] for r in result):
        die(f"importdescriptors: {result}")
    for wallet in ("funds", "drill"):
        cli("n1", "-named", "createwallet", f"wallet_name={wallet}", net=net)
    net["coinbase_address"] = cli("n1", "getnewaddress", wallet="funds", net=net)
    save_network(net)
    mine(110, net)
    # 2. The tripwire outputs: two of M3's and three lattice tripwires, all of the drill wallet (any outputs the
    # harness can spend will do); the third lattice tripwire is the drill output.
    outputs = [{cli("n1", "getnewaddress", wallet="drill", net=net): 0.001} for _ in range(5)]
    txid = cli("n1", "-named", "send", f"outputs={json.dumps(outputs)}", "fee_rate=2", wallet="funds", net=net)["txid"]
    tx = cli("n1", "getrawtransaction", txid, 1, net=net)
    by_address = {o["scriptPubKey"]["address"]: o["n"] for o in tx["vout"]}
    vouts = [by_address[list(o)[0]] for o in outputs]
    net["tripwires"] = [f"{txid}:{v}" for v in vouts[:2]]
    net["lattice_tripwires"] = [f"{txid}:{v}" for v in vouts[2:]]
    net["drill"] = net["lattice_tripwires"][2]
    if m5:
        net["outputs"] = {name: {"outpoint": outpoint, "spent": False, "height": None}
                          for name, outpoint in zip(
                              ("standing-0", "standing-1", "m3-drill", "lattice-drill"),
                              (net["tripwires"][0], net["lattice_tripwires"][0],
                               net["tripwires"][1], net["lattice_tripwires"][2]))}
    mine(1, net)
    # 3. Every node with the rules (n3 without the lattice tripwire), from heights still ahead.
    stop_nodes(net)
    net["rules"] = True
    save_network(net)
    start_nodes(net)
    for n in NODES:
        for _ in range(100):
            if cli(n, "getconnectioncount", net=net) >= 1:
                break
            time.sleep(0.2)
    if m5:
        mine(TRIPWIRE - cli("n1", "getblockcount", net=net), net)
        tripwire("m3-drill")
        net = network()
        mine(H4T - cli("n1", "getblockcount", net=net), net)
        if os.environ.get("PRIVNET_LATTICE_DRILL") != "keep":
            tripwire("lattice-drill")
            net = network()
        mine(h5 - 10 - cli("n1", "getblockcount", net=net), net)
        prepared = web_prepare(web_tree, path("site"), net)
        net["sites"] = {site: prepared for site in SITES}
        save_network(net)
        start_gate(net)
    start_sites(net)
    write_wallet_configs(net)
    print(json.dumps({"height": cli("n1", "getblockcount", net=net), **{k: net[k] for k in ("challenge", "tripwires", "lattice_tripwires", "drill")}}, indent=2))


def write_wallet_configs(net):
    """The wallet's network files: both M4 sources (A and B), and one with the source that has not upgraded (A and C)."""
    for name, sites in (("wallet-ab.json", "AB"), ("wallet-ac.json", "AC")):
        config = {"api_bases": [f"http://127.0.0.1:{SITES[s][1]}" for s in sites], "signet_challenge": net["challenge"],
                  "heights": net["heights"], "lattice_tripwires": net["lattice_tripwires"],
                  # No ML-DSA-44 block signature on this network: a height above anything it reaches.
                  "pqblock": {"height": 1_000_000, "key": None}}
        if net.get("m5"):
            config["standing_tripwires"] = {"ec": [net["outputs"]["standing-0"]["outpoint"]],
                                            "mldsa": [net["outputs"]["standing-1"]["outpoint"]]}
            config["v2_first_height"] = net["v2_first_height"]
        with open(path(name), "w") as f:
            json.dump(config, f, indent=2)


def pay(address, amount):
    return cli("n1", "-named", "send", f"outputs={json.dumps([{address: float(amount)}])}", "fee_rate=2", wallet="funds")["txid"]


def drill():
    """Spends the drill lattice tripwire output to the funds wallet."""
    net = network()
    txid, vout = net["drill"].split(":")
    to = cli("n1", "getnewaddress", wallet="funds")
    raw = cli("n1", "createrawtransaction", json.dumps([{"txid": txid, "vout": int(vout)}]), json.dumps([{to: 0.0009}]))
    signed = cli("n1", "signrawtransactionwithwallet", raw, wallet="drill")
    if not signed["complete"]:
        die(f"drill: {signed}")
    return cli("n1", "sendrawtransaction", signed["hex"])


def on_every_node(method, height):
    """invalidateblock or reconsiderblock of the block at HEIGHT on every node. The block's hash is the one
    invalidated last (kept in network.json): after invalidateblock no node has a block at that height."""
    net = network()
    out = {}
    if method == "invalidateblock":
        net["invalidated"] = cli("n1", "getblockhash", height, net=net)
        save_network(net)
    block = net["invalidated"]
    for n in NODES:
        cli(n, method, block, net=net)
        out[n] = {"block": block, "tip": cli(n, "getblockcount", net=net)}
    refresh_outputs(net)
    return out


def refresh_outputs(net):
    if not net.get("m5") or "outputs" not in net:
        return
    for output in net["outputs"].values():
        if "txid" not in output:
            continue
        transaction = cli("n1", "getrawtransaction", output["txid"], 1, net=net, check=False)
        confirmed = isinstance(transaction, dict) and transaction.get("confirmations", 0) > 0
        output["spent"] = confirmed
        output["height"] = (cli("n1", "getblockheader", transaction["blockhash"], net=net)["height"]
                            if confirmed else None)
    save_network(net)


def m5_height():
    try:
        height = int(os.environ.get("PRIVNET_H5", "300"))
    except ValueError:
        die("PRIVNET_H5 must be an integer")
    if height < 180 or height > 2000:
        die("PRIVNET_H5 must be between 180 and 2000")
    return height


def sha256_file(filename):
    digest = hashlib.sha256()
    with open(filename, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepared_tree(tree, net):
    tree = os.path.realpath(tree)
    try:
        with open(os.path.join(tree, ".privnet-prepared.json")) as stream:
            marker = json.load(stream)
        expected = {"signet_challenge": net["challenge"], "h5": net["h5"],
                    "v2_first_height": net["v2_first_height"]}
        if marker["network"] != expected or os.path.exists(os.path.join(tree, ".privnet-incomplete")):
            raise ValueError("network mismatch or incomplete build")
        for name, digest in marker["bundles"].items():
            if os.path.basename(name) != name or sha256_file(os.path.join(tree, "ark0web", "static", name)) != digest:
                raise ValueError("bundle mismatch")
        if not marker["bundles"]:
            raise ValueError("no bundles")
    except (OSError, ValueError, KeyError) as error:
        die(f"unprepared web tree {tree}: {error}")
    return tree


def web_prepare(tree, out, net=None):
    net = net or network()
    tree, out = os.path.realpath(tree), os.path.realpath(out)
    if not net.get("m5"):
        die("web-prepare requires M5")
    if os.path.commonpath((tree, out)) in (tree, out):
        die("TREE and OUT must not contain each other")
    if os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out)):
        die("OUT must be new or empty")
    os.makedirs(out, exist_ok=True)
    incomplete = os.path.join(out, ".privnet-incomplete")
    with open(incomplete, "w") as stream:
        stream.write("Build incomplete\n")
    config = {"signet_challenge": net["challenge"], "h5": net["h5"],
              "v2_first_height": net["v2_first_height"]}
    with tempfile.TemporaryDirectory(prefix="privnet-build-") as scratch:
        config_file = os.path.join(scratch, "network.json")
        bundles = os.path.join(scratch, "bundles")
        os.mkdir(bundles)
        with open(config_file, "w") as stream:
            json.dump(config, stream)
        result = subprocess.run(["node", "build.mjs", "--test-network", config_file, "--outdir", bundles],
                                cwd=os.path.join(tree, "wallet"), capture_output=True, text=True)
        print(result.stdout, end="", flush=True)
        print(result.stderr, end="", file=sys.stderr, flush=True)
        if result.returncode:
            die("web build failed: " + result.stderr)
        line = (f"Test network: SHA-256 {hashlib.sha256(bytes.fromhex(net['challenge'])).hexdigest()}, "
                f"h5 {net['h5']}, v2_first_height {net['v2_first_height']}")
        names = sorted(os.listdir(bundles))
        if line not in result.stdout.splitlines() or not names:
            die("build did not emit the test-network line and bundles")
        for name in names:
            if not name.endswith(".js") or not os.path.isfile(os.path.join(bundles, name)) or not os.path.isfile(os.path.join(tree, "ark0web", "static", name)):
                die(f"unexpected build output: {name}")
        def ignore(directory, entries):
            return [name for name in entries if
                    (directory == os.path.join(tree, "wallet") and name == "node_modules")
                    or name in (".privnet-prepared.json", ".privnet-incomplete")]
        shutil.copytree(tree, out, dirs_exist_ok=True, ignore=ignore)
        for name in names:
            shutil.copyfile(os.path.join(bundles, name), os.path.join(out, "ark0web", "static", name))
        marker = {"network": config, "bundles": {name: sha256_file(os.path.join(bundles, name)) for name in names}}
        with open(os.path.join(out, ".privnet-prepared.json"), "w") as stream:
            json.dump(marker, stream, indent=2)
    os.remove(incomplete)
    return out


def site_restart(site, tree=None):
    net = network()
    if site not in SITES:
        die("unknown site")
    if net.get("m5"):
        tree = prepared_tree(tree or net["sites"][site], net)
    elif tree is not None:
        die("alternate trees require M5")
    stop_sites(site)
    import socket
    for _ in range(100):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", SITES[site][1])) != 0:
                break
        time.sleep(0.1)
    else:
        die("old site listener did not stop")
    if net.get("m5"):
        net["sites"][site] = tree
        save_network(net)
    start_sites(net, site)


def tripwire(name):
    net = network()
    if not net.get("m5"):
        die("tripwire requires M5")
    if name not in net["outputs"]:
        die("unknown tripwire")
    output = net["outputs"][name]
    txid, vout = output["outpoint"].split(":")
    # The node is authoritative after reorganisation.
    if cli("n1", "gettxout", txid, int(vout), net=net) is None:
        die("tripwire already spent")
    address = cli("n1", "getnewaddress", wallet="funds", net=net)
    raw = cli("n1", "createrawtransaction", json.dumps([{"txid": txid, "vout": int(vout)}]),
              json.dumps([{address: 0.0009}]), net=net)
    signed = cli("n1", "signrawtransactionwithwallet", raw, wallet="drill", net=net)
    if not signed["complete"]:
        die("tripwire signing failed")
    spend = cli("n1", "sendrawtransaction", signed["hex"], net=net)
    height = mine(1, net)
    output.update(spent=True, height=height, txid=spend)
    save_network(net)
    return {"txid": spend, "height": height}


def gate(command):
    if not network().get("m5"):
        die("gate requires M5")
    request = urllib.request.Request(f"http://127.0.0.1:{GATE_CONTROL}/",
                                     data=command.encode("ascii"), method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def start_gate(net):
    if not net.get("m5"):
        return
    log = open(path("gate.log"), "ab")
    proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(__file__), "rpcgate.py"),
                             str(GATE_RPC), str(GATE_CONTROL), str(NODES["n1"])],
                            stdout=log, stderr=log, start_new_session=True)
    with open(path("gate.pid"), "w") as stream:
        stream.write(str(proc.pid))
    for _ in range(100):
        try:
            gate("status")
            return
        except OSError:
            time.sleep(0.1)
    die("gate did not start")


def stop_gate():
    if os.path.exists(path("gate.pid")):
        with open(path("gate.pid")) as stream:
            pid = int(stream.read())
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass
        os.remove(path("gate.pid"))


def main():
    if len(sys.argv) < 2:
        die(__doc__)
    command, args = sys.argv[1], sys.argv[2:]
    if command == "setup":
        setup()
    elif command == "start":
        net = network()
        start_nodes(net)
        start_gate(net)
        start_sites(net)
    elif command == "stop":
        stop_sites()
        net = network()
        if net.get("m5"):
            stop_gate()
        stop_nodes(net)
    elif command == "mine":
        print(mine(int(args[0])))
    elif command == "pay":
        print(pay(args[0], args[1]))
    elif command == "drill":
        print(drill())
    elif command in ("invalidate", "reconsider"):
        print(json.dumps(on_every_node(command + "block", int(args[0]))))
    elif command == "cli":
        out = cli(args[0], *args[1:], wallet=os.environ.get("PRIVNET_WALLET"))
        print(json.dumps(out, indent=2) if not isinstance(out, str) else out)
    elif command == "tripwire":
        print(json.dumps(tripwire(args[0])))
    elif command == "gate":
        print(json.dumps(gate(args[0])))
    elif command == "web-prepare":
        web_prepare(args[0], args[1])
    elif command in ("site-stop", "site-start"):
        if len(args) != 1 or args[0] not in SITES:
            die(f"{command} needs site A, B or C")
        if not DIR:
            die("set PRIVNET_DIR")
        try:
            net = network()
        except (OSError, ValueError):
            die(f"{DIR} does not have a privnet network.json")
        if (not isinstance(net, dict) or not isinstance(net.get("challenge"), str) or not net["challenge"]
                or type(net.get("time_base")) is not int or not isinstance(net.get("rules"), bool)):
            die(f"{DIR} does not have a privnet network.json")
        if command == "site-stop":
            stop_sites(args[0])
        else:
            start_sites(net, args[0], require_stopped=True)
    elif command == "site-restart":
        site_restart(args[0], args[1] if len(args) > 1 else None)
    elif command == "info":
        print(json.dumps(network(), indent=2))
    else:
        die(__doc__)


if __name__ == "__main__":
    main()
