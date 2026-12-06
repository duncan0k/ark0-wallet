#!/usr/bin/env python3
"""The checks of the privnet build against the private network that privnet.py made (README.md).

Each wallet step runs the privnet_e2e test of the wallet crate (src/privnet_e2e.rs) with the feature on, through
the wallet's command layer; each answer, and the nodes' answers, go to $PRIVNET_DIR/evidence/, and a summary to
$PRIVNET_DIR/evidence/results.json.

    checks.py all            every check, in order, on a network fresh from `privnet.py setup`
    checks.py <name> ...     numbered M4 checks or m1 through m11 on M5, in the requested order

Environment: as privnet.py, and PRIVNET_WALLET_SRC (the wallet's src-tauri directory).
"""
import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import privnet  # noqa: E402
from privnet import H4T, MARGIN, cli, mine, path  # noqa: E402

WALLET_SRC = os.environ.get("PRIVNET_WALLET_SRC", "")
# Seconds a person takes before each step and between a plan and its confirmation. The site lets one visitor
# (here every step, from 127.0.0.1) look up 20 addresses at once and one a second after that; a refresh looks
# up 7 here, a plan 7 and its confirmation 13 more (README.md, "The site's limits").
PACE = int(os.environ.get("PRIVNET_PACE", "25"))
OPENS = H4T + MARGIN
RESULTS = {}


def evidence(name):
    os.makedirs(path("evidence"), exist_ok=True)
    return path("evidence", name)


def record(check, ok, summary, **facts):
    RESULTS[check] = {"ok": ok, "summary": summary, **facts}
    with open(evidence("results.json"), "w") as f:
        json.dump(RESULTS, f, indent=2)
    print(f"{'PASS' if ok else 'FAIL'} {check}: {summary}", flush=True)


def step(name, label, wallet="wallet-created", config="wallet-ab.json", signal=None, **args):
    """One wallet step; its JSON answer."""
    out = evidence(f"{label}.json")
    env = dict(os.environ, ARK0_PRIVNET_CONFIG=path(config), ARK0_PRIVNET_WALLET_DIR=path(wallet),
               ARK0_PRIVNET_STEP=name, ARK0_PRIVNET_ARGS=json.dumps(args), ARK0_PRIVNET_OUT=out)
    if signal:
        env["ARK0_PRIVNET_SIGNAL"] = signal
    env["ARK0_PRIVNET_PACE"] = str(PACE)
    os.makedirs(path(wallet), exist_ok=True)
    time.sleep(PACE)
    run = subprocess.run(["cargo", "test", "--locked", "-j", "4", "--features", "privnet", "--lib", "--",
                          "--exact", "app::privnet_e2e::privnet_e2e", "--nocapture"],
                         cwd=WALLET_SRC, env=env, capture_output=True, text=True)
    if run.returncode != 0:
        with open(evidence(f"{label}.log"), "w") as f:
            f.write(run.stdout + run.stderr)
        raise SystemExit(f"step {label} failed; see {evidence(label + '.log')}")
    with open(out) as f:
        return json.load(f)["answer"]


def mempool_has(n, txid):
    out = cli(n, "getmempoolentry", txid, check=False)
    return not isinstance(out, tuple)


def confirmations(n, txid):
    tx = cli(n, "getrawtransaction", txid, 1, check=False)
    return tx.get("confirmations", 0) if isinstance(tx, dict) else None


def tip():
    return cli("n1", "getblockcount")


def mine_to(height):
    if tip() < height:
        mine(height - tip())
    return tip()


def pq2(answer):
    view = answer["ok"]["pq2"]
    return {k: view[k] for k in ("blocked", "allowed", "spend_allowed", "opens_at", "mldsa44_allowed", "mldsa_disabled", "spendable", "pending", "incoming")}


def node_address():
    return cli("n1", "getnewaddress", wallet="funds")


def check1():
    mine_to(OPENS - 2)
    seen = []
    for label in ("c1-below", "c1-just-below"):
        overview = step("overview", f"{label}-overview")
        address = step("address", f"{label}-address")
        seen.append({"tip": overview["ok"]["chain"]["tip"], "pq2": pq2(overview), "address": address["address"]})
        if label == "c1-below":
            mine_to(OPENS - 1)
    ok = all(s["pq2"]["blocked"] == "waiting" and s["pq2"]["opens_at"] == OPENS and s["address"] == {"error": "pq2_waiting"} for s in seen)
    record("1", ok, f"at tips {seen[0]['tip']} and {seen[1]['tip']}: blocked 'waiting', opens_at {OPENS}, new address refused 'pq2_waiting'", seen=seen)


def check3():
    """One source the node that has not upgraded (site C on n3), at H4T + 6."""
    mine_to(OPENS)
    overview = step("overview", "c3-overview", wallet="wallet-ac", config="wallet-ac.json")
    address = step("address", "c3-address", wallet="wallet-ac", config="wallet-ac.json")
    c_state = json.loads(subprocess.run(["curl", "-s", f"http://127.0.0.1:{privnet.SITES['C'][1]}/api/state"], capture_output=True, text=True).stdout)
    view = overview["ok"]
    ok = (address["address"] == {"error": "pq2_source_not_upgraded"} and view["pq2"] is not None
          and view["pq2"]["blocked"] == "source_not_upgraded" and not view["pq2"]["allowed"])
    record("3", ok, f"tip {view['chain']['tip'] if view['chain'] else None}; sources A and C: pq2 {view['pq2'] and pq2(overview)}; new address {address['address']}",
           c_deployments=c_state.get("deployments"), c_lattice=(c_state.get("tripwire") or {}).get("lattice"),
           chain=view["chain"], problem=view["problem"], address=address)


def check2():
    mine_to(OPENS)
    addresses = []
    for i in range(3):
        a = step("address", f"c2-address-{i}")
        addresses.append(a["address"])
    ok_issue = all("ok" in a for a in addresses)
    payments = {}
    for i, a in enumerate(addresses):
        if "ok" in a:
            payments[a["ok"]["address"]] = privnet.pay(a["ok"]["address"], "0.003")
    before = step("overview", "c2-overview-mempool")
    mined = mine(1)
    after = step("overview", "c2-overview-confirmed")
    coins = [{"address": a["address"], "index": a["index"], "spendable": a["spendable"], "coins": a["coins"]} for a in after["ok"]["pq2"]["addresses"]]
    ok = ok_issue and len(coins) == 3 and all(c["spendable"] == 300_000 and c["coins"][0]["status"] == "protected" for c in coins)
    with open(evidence("c2-addresses.json"), "w") as f:
        json.dump([a["ok"] for a in addresses if "ok" in a], f, indent=2)
    record("2", ok, f"at tip {OPENS}: addresses {[a.get('ok', a).get('index', a) for a in addresses]} issued; paid 0.003 each; "
           f"the wallet saw {before['ok']['pq2']['incoming']} sat incoming, then {after['ok']['pq2']['spendable']} sat spendable at {mined}",
           addresses=addresses, payments=payments, incoming=pq2(before), confirmed=coins)


def addresses_of_check2():
    with open(evidence("c2-addresses.json")) as f:
        return [a["address"] for a in json.load(f)]


def spend_and_confirm(check, label, frm, path_name):
    to = node_address()
    answer = step("send", label, to=to, amount="0.001", **({"from": frm}), **({"path": path_name} if path_name else {}))
    plan, sent = answer["plan"], answer.get("send", {})
    txid = sent.get("ok", {}).get("txid")
    accepted = {n: mempool_has(n, txid) for n in ("n1", "n2")} if txid else {}
    mined = mine(1) if txid else None
    confirmed = {n: confirmations(n, txid) for n in ("n1", "n2")} if txid else {}
    result = sent.get("ok", {}).get("result")
    return plan, sent, txid, accepted, mined, confirmed, result


def check4():
    a0 = addresses_of_check2()[0]
    plan, sent, txid, accepted, mined, confirmed, result = spend_and_confirm("4", "c4-send", a0, None)
    ok = bool(txid) and plan.get("signature") == "slhdsa128s" and all(accepted.values()) and all(c == 1 for c in confirmed.values())
    record("4", ok, f"leaf B (signature {plan.get('signature')}, {plan.get('pq2', {}).get('witness_bytes')} witness bytes): {txid}, "
           f"in the mempool of n1/n2 {accepted}, confirmed at {mined} {confirmed}", plan=plan, result=result, txid=txid)


def check5():
    a1 = addresses_of_check2()[1]
    plan, sent, txid, accepted, mined, confirmed, result = spend_and_confirm("5", "c5-send", a1, "mldsa44")
    ok = bool(txid) and plan.get("signature") == "mldsa44" and all(accepted.values()) and all(c == 1 for c in confirmed.values())
    record("5", ok, f"leaf A (signature {plan.get('signature')}, {plan.get('pq2', {}).get('witness_bytes')} witness bytes): {txid}, "
           f"in the mempool of n1/n2 {accepted}, confirmed at {mined} {confirmed}", plan=plan, result=result, txid=txid)


def check6():
    a2 = addresses_of_check2()[2]
    signal = path("signal")
    os.makedirs(signal, exist_ok=True)
    for f in ("held-ready", "held-go"):
        if os.path.exists(os.path.join(signal, f)):
            os.remove(os.path.join(signal, f))
    to = node_address()
    held = {}
    thread = threading.Thread(target=lambda: held.update(step("held", "c6-held", signal=signal, to=to, amount="0.001", path="mldsa44", **{"from": a2})))
    thread.start()
    for _ in range(3000):
        if os.path.exists(os.path.join(signal, "held-ready")) or not thread.is_alive():
            break
        time.sleep(0.2)
    state_before = cli("n1", "gettripwireinfo")["lattice"]
    drill_txid = privnet.drill()
    drill_block = mine(1)
    state_after = {n: cli(n, "gettripwireinfo").get("lattice") if n != "n3" else None for n in privnet.NODES}
    with open(os.path.join(signal, "held-go"), "w") as f:
        f.write("go\n")
    thread.join()
    send = held.get("send", {})
    result = send.get("ok", {}).get("result")
    rebuilt = send.get("ok", {}).get("rebuilt")
    held_txid = send.get("ok", {}).get("txid")
    rebuilt_send = held.get("rebuilt_send", {})
    rebuilt_txid = rebuilt_send.get("ok", {}).get("txid")
    accepted = {n: mempool_has(n, rebuilt_txid) for n in ("n1", "n2")} if rebuilt_txid else {}
    # What the node itself says of the held spend: the wallet's record of it, and testmempoolaccept is not
    # possible without its hex; the API passed the node's reason on.
    mined = mine(1) if rebuilt_txid else None
    confirmed = {n: confirmations(n, rebuilt_txid) for n in ("n1", "n2")} if rebuilt_txid else {}
    overview = step("overview", "c6-offers-overview")
    # Asked for ML-DSA-44 from an address that still holds coins (the held coin may have gone in the rebuild).
    holding = next(a["address"] for a in overview["ok"]["pq2"]["addresses"] if a["spendable"] > 0)
    offers = step("plan", "c6-offers-plan", to=to, amount="0.0005", path="mldsa44", **{"from": holding})
    reason = result.get("reason") if isinstance(result, dict) and result.get("kind") == "rejected" else None
    # The node adds the input and the transaction after its message.
    expected = "mempool-script-verify-flag-failed (ML-DSA-44 signature checks are disabled in this leaf)"
    reason_ok = bool(reason) and (reason == expected or reason.startswith(expected + ", "))
    no_ml = overview["ok"]["pq2"]["mldsa44_allowed"] is False and offers.get("ok", {}).get("signature") == "slhdsa128s"
    # A rebuild that came with the refusal must confirm; without one, check 6b takes it from the activity view.
    ok = reason_ok and no_ml and (not rebuilt_txid or all(c == 1 for c in confirmed.values()))
    record("6", ok, f"drill {drill_txid} at {drill_block}; held leaf-A spend {held_txid}: {result}; ML-DSA-44 offered after: "
           f"{overview['ok']['pq2']['mldsa44_allowed']} (plan asked for it: {offers.get('ok', {}).get('signature')}, reason {offers.get('ok', {}).get('pq2', {}).get('mldsa44_reason')}); "
           f"rebuild with the refusal: {rebuilt_txid or held.get('rebuild_at_once')}, mempool {accepted}, confirmed at {mined} {confirmed}",
           drill=drill_txid, drill_block=drill_block, lattice_before=state_before, lattice_after=state_after, held=held,
           offers=offers, overview_pq2=pq2(overview))


def check7():
    overview = step("overview", "c7-overview", wallet="wallet-legacy", legacy=True)
    address = step("address", "c7-address", wallet="wallet-legacy", legacy=True)
    view = overview["ok"]["pq2"]
    ok = view["blocked"] == "legacy" and "error" in address["address"]
    record("7", ok, f"backup-code wallet: pq2 blocked {view['blocked']!r}, allowed {view['allowed']}; new address {address['address']}",
           pq2=pq2(overview), address=address)


def wait_sites(height, deployed_limits=False, block_hash=None):
    """Until sites A and B report this tip: the site keeps its view of the node for five seconds."""
    if deployed_limits or block_hash is not None:
        def matches(status, body):
            return (status == 200 and body.get("blocks") == height
                    and (block_hash is None or ((body.get("tripwire") or {}).get("tip_hash") == block_hash
                         and (body.get("tripwire") or {}).get("tip_height") == height)))
        return poll_sites("AB", matches, deployed_limits)
    for _ in range(200):
        blocks = []
        for site in "AB":
            try:
                body = subprocess.run(["curl", "-s", f"http://127.0.0.1:{privnet.SITES[site][1]}/api/state"], capture_output=True, text=True).stdout
                blocks.append(json.loads(body).get("blocks"))
            except ValueError:
                blocks.append(None)
        if blocks == [height, height]:
            return
        time.sleep(0.1)
    raise SystemExit(f"the sites did not reach {height}")


def check8():
    height = tip()
    invalidated = privnet.on_every_node("invalidateblock", OPENS)
    wait_sites(OPENS - 1)
    below = step("overview", "c8-overview-invalidated")
    address_below = step("address", "c8-address-invalidated")
    reconsidered = privnet.on_every_node("reconsiderblock", OPENS)
    privnet.wait_synced(privnet.network(), height)
    wait_sites(height)
    above = step("overview", "c8-overview-reconsidered")
    address_above = step("address", "c8-address-reconsidered")
    ok = (below["ok"]["pq2"]["blocked"] == "waiting" and address_below["address"] == {"error": "pq2_waiting"}
          and above["ok"]["pq2"]["blocked"] is None and "ok" in address_above["address"])
    record("8", ok, f"invalidateblock {OPENS} on every node: tip {below['ok']['chain']['tip']}, pq2 blocked {below['ok']['pq2']['blocked']!r}, "
           f"new address {address_below['address']}; reconsiderblock: tip {above['ok']['chain']['tip']}, blocked {above['ok']['pq2']['blocked']!r}, "
           f"new address {address_above['address']}", invalidated=invalidated, reconsidered=reconsidered,
           below=pq2(below), above=pq2(above))


def check6b():
    """After check 6, when the wallet offered no rebuild with the refusal: the activity view's offer, and the
    rebuild through leaf B of the same coin, confirmed."""
    held = RESULTS["6"]["held"]
    if held.get("rebuilt_send"):
        return record("6b", True, "the rebuild came with the refusal and was confirmed in check 6")
    held_txid = held["send"]["ok"]["txid"]
    coin = next(r["outpoints"] for r in held["records"] if r["txid"] == held_txid)
    activity = step("activity", "c6b-activity")
    item = next(a for a in activity["ok"] if a["txid"] == held_txid)
    offers = step("plan", "c6b-offers-plan", to=node_address(), amount="0.0005", path="mldsa44", **{"from": item["address"]})
    rebuild = step("rebuild", "c6b-rebuild", txid=held_txid, confirm=True)
    sent = rebuild.get("send", {}).get("ok", {})
    txid = sent.get("txid")
    spent = cli("n1", "getrawtransaction", txid, 1)["vin"] if txid else []
    same_coin = [f"{i['txid']}:{i['vout']}" for i in spent] == coin
    accepted = {n: mempool_has(n, txid) for n in ("n1", "n2")} if txid else {}
    mined = mine(1) if txid else None
    confirmed = {n: confirmations(n, txid) for n in ("n1", "n2")} if txid else {}
    ok = (item["rebuild"] is True and offers.get("ok", {}).get("signature") == "slhdsa128s"
          and offers["ok"]["pq2"]["mldsa44_reason"] == "disabled" and rebuild["plan"].get("signature") == "slhdsa128s"
          and same_coin and sent.get("result", {}).get("kind") == "sent" and all(c == 1 for c in confirmed.values()))
    record("6b", ok, f"activity offers a rebuild of {held_txid}: {item['rebuild']}; a plan asking for ML-DSA-44 from {item['address'][:16]}...: "
           f"{offers.get('ok', {}).get('signature')} ({offers.get('ok', {}).get('pq2', {}).get('mldsa44_reason')}); the rebuild through leaf B "
           f"{txid} spends the same coin {coin}: {same_coin}; mempool {accepted}; confirmed at {mined} {confirmed}",
           activity_item=item, offers=offers, rebuild=rebuild, txid=txid)


def check10():
    """Below H4T + 6: a restored wallet's scan keeps its empty pq2 addresses, and a payment from its funded
    ML-DSA-44 account to one of them is refused (no pq2 output before pq2 opens)."""
    mine_to(OPENS - 4)
    scan = step("scan", "c10-scan", wallet="wallet-gate", restore=True)
    overview = step("overview", "c10-overview", wallet="wallet-gate", restore=True)
    mldsa44 = next(a["address"] for a in overview["ok"]["accounts"] if a["kind"] == "mldsa44")
    funding = privnet.pay(mldsa44, "0.002")
    mined = mine(1)
    kept = step("overview", "c10-overview-funded", wallet="wallet-gate", restore=True)
    spendable = next(a["spendable"] for a in kept["ok"]["accounts"] if a["kind"] == "mldsa44")
    with open(path("wallet-gate", "pq2.json")) as f:
        book = json.load(f)
    reserved = sorted(int(i) for i in book["chains"][0]["addresses"] if int(i) not in book["chains"][0]["handed_out"])
    to = book["chains"][0]["addresses"][str(reserved[3])]
    plan = step("plan_account", "c10-plan", wallet="wallet-gate", restore=True, kind="mldsa44", to=to, amount="0.001")
    ok = (scan.get("scan", {}).get("ok") is not None and spendable == 200_000 and tip() < OPENS
          and plan == {"error": "destination_not_ready"})
    record("10", ok, f"tip {tip()} (below {OPENS}): scan {scan.get('scan')}, ML-DSA-44 account funded {funding} at {mined} "
           f"({spendable} sat); a payment from it to kept pq2 index {reserved[3]}: {plan}",
           scan=scan, funding=funding, kept_index=reserved[3], to=to, plan=plan)


def check9():
    """At H4T + 6, after check 2: the same words restored on another device (not made here). Its recovery scan
    completes within the site's limits, finds every index check 2 paid, and an address is then issued."""
    paid = addresses_of_check2()
    scan = step("scan", "c9-scan", wallet="wallet-restored", restore=True)
    overview = step("overview", "c9-overview", wallet="wallet-restored", restore=True)
    address = step("address", "c9-address", wallet="wallet-restored", restore=True)
    result = scan.get("scan", {}).get("ok", {})
    seen = {a["address"]: a["spendable"] for a in overview["ok"]["pq2"]["addresses"]}
    ok = (bool(result) and result.get("found") == len(paid) and all(seen.get(a) == 300_000 for a in paid)
          and "ok" in address["address"] and address["address"]["ok"]["index"] == result["issued"][0])
    record("9", ok, f"restored from its words at tip {overview['ok']['chain']['tip']}: scan {result or scan.get('scan')} in "
           f"{scan.get('seconds', 0):.1f} s; coins seen on {sorted(seen.values())}; then address {address['address']}",
           seconds=scan.get("seconds"), scan=scan, pq2=pq2(overview), address=address)


CHECKS = {"10": check10, "1": check1, "3": check3, "2": check2, "9": check9, "4": check4, "5": check5, "6": check6, "6b": check6b, "7": check7, "8": check8}


C0, E2, E4 = "c0-pq2", "e2-pq2", "e4-hybrid3"
ML, SLH = "mldsa44", "slhdsa128s"
PAIRED_NODES = ("n1", "n2")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def poll_sites(sites, matches, deployed_limits):
    deadline = time.monotonic() + (60 if deployed_limits else 20)
    replies = {}
    while time.monotonic() < deadline:
        replies = {}
        for site in sites:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            url = f"http://127.0.0.1:{privnet.SITES[site][1]}/api/state"
            reply = subprocess.run(["curl", "-s", "--max-time", str(min(5, remaining)), "-w", "\\n%{http_code}", url],
                                   capture_output=True, text=True)
            raw, _, status = reply.stdout.rpartition("\n")
            try:
                body = json.loads(raw)
            except ValueError:
                body = None
            replies[site] = {"status": int(status) if status.isdigit() else 0,
                             "body": body if isinstance(body, dict) else {}}
        if len(replies) == len(sites) and all(matches(**reply) for reply in replies.values()):
            return replies
        time.sleep(min(1 if deployed_limits else 0.1, max(0, deadline - time.monotonic())))
    raise ValueError(f"sites {sites} did not reach the requested state; last replies: {replies}")


def m5_tip(net, facts, label, height):
    facts[label] = {"nodes": {n: cli(n, "getblockcount") for n in privnet.NODES}}
    require(all(t == height for t in facts[label]["nodes"].values()), f"{label}: expected tip {height}")
    block_hash = cli("n1", "getbestblockhash")
    facts[label]["sites"] = wait_sites(height, net.get("deployed_limits", False), block_hash)


def m5_step(facts, label, name, **args):
    facts[label] = step(name, label, **args)
    return facts[label]


def m5_overview(facts, label, template=None, blocked=None, height=None, **args):
    view = m5_step(facts, label, "overview", **args)["ok"]
    require(view["problem"] is None, f"{label}: wallet's overview has a problem")
    if template is not None:
        require(view["v2"]["template"] == template, f"{label}: expected template {template}")
    if blocked is not None:
        require(view["v2"]["e4_blocked"] in blocked, f"{label}: expected e4_blocked in {blocked}")
    if height is not None:
        require(view["chain"]["tip"] == height, f"{label}: expected wallet tip {height}")
    return view


def m5_address(facts, label, template, **args):
    address = m5_step(facts, label, "v2_address", **args)["address"]["ok"]
    require(address["template"] == template and bool(address["address"]), f"{label}: expected a {template} address")
    return address["address"]


def tx_outpoint(output):
    return (output["txid"], output["vout"])


def m5_fund(facts, label, address, amount, count=1):
    payments = []
    facts[label] = payments
    for _ in range(count):
        txid = privnet.pay(address, amount)
        tx = cli("n1", "getrawtransaction", txid, 1)
        outputs = [out for out in tx["vout"] if out["scriptPubKey"].get("address") == address]
        require(len(outputs) == 1 and all(item["txid"] != txid for item in payments),
                f"{label}: expected a separate transaction paying {address}")
        output = outputs[0]
        sats = round(output["value"] * 100_000_000)
        require(sats == round(float(amount) * 100_000_000), f"{label}: incorrect funding amount")
        payments.append({"txid": txid, "vout": output["n"], "sats": sats, "address": address})
    return payments


def m5_confirmed(facts, label, txids):
    confirmations_by_txid = {txid: {n: confirmations(n, txid) for n in PAIRED_NODES} for txid in txids}
    facts[label] = confirmations_by_txid
    require(confirmations_by_txid and all(c == 1 for nodes in confirmations_by_txid.values() for c in nodes.values()),
            f"{label}: expected one confirmation on both nodes")


def m5_mine_payments(facts, label, payments):
    facts[f"{label}-height"] = mine(1)
    m5_confirmed(facts, f"{label}-confirmations", [p["txid"] for p in payments])


def m5_confirm(facts, label, send, to, plan):
    result = send["ok"]
    txid = result["txid"]
    require(bool(txid) and result["result"]["kind"] == "sent" and result["result"]["txid"] == txid,
            f"{label}: wallet did not report the transaction sent")
    previous_tip = tip()
    facts[f"{label}-height"] = mine(1)
    require(facts[f"{label}-height"] == previous_tip + 1, f"{label}: expected one new block")
    m5_confirmed(facts, f"{label}-confirmations", [txid])
    tx = cli("n1", "getrawtransaction", txid, 1)
    facts[f"{label}-transaction"] = tx
    require(any(o["scriptPubKey"].get("address") == to and round(o["value"] * 100_000_000) == plan["send"]
                for o in tx["vout"]), f"{label}: the mined payment must pay {plan['send']} sats to {to}")
    return tx


def input_outpoints(tx):
    return {tx_outpoint(coin) for coin in tx["vin"]}


def v2_coins(view):
    return {template: {tx_outpoint(coin): coin["sats"] for address in book["addresses"]
                       for coin in address["coins"] if coin["height"] is not None}
            for template, book in view["v2"]["templates"].items()}


def plan_inputs(plan):
    inputs = plan["v2"]["inputs"]
    require(len(inputs) == plan["inputs"] and inputs, "plan must list all its inputs")
    return inputs


def check_leaves(plan, leaves):
    inputs = plan_inputs(plan)
    require(all(i["template"] in leaves and i["signature"] == leaves[i["template"]] for i in inputs),
            "plan has an unexpected input leaf")
    return inputs


def require_input(plan, template, signature, funding=None):
    inputs = plan_inputs(plan)
    require(any(i["template"] == template and i["signature"] == signature
                and (funding is None or tx_outpoint(i["coin"]) == tx_outpoint(funding)) for i in inputs),
            f"expected an input of {template} through {signature}")


def m1(net, facts):
    """Both c0-pq2 leaves work before the standing address gate."""
    height = net["h5"] - 10
    m5_tip(net, facts, "m1-start", height)
    states = {n: cli(n, "gettripwireinfo") for n in PAIRED_NODES}
    facts["m1-tripwires"] = states
    for name, group, state in (("standing-0", "ec_tripwires", "unspent"),
                               ("standing-1", "mldsa_tripwires", "unspent"),
                               ("m3-drill", "tripwires", "missing"),
                               ("lattice-drill", "tripwires", "missing")):
        output = net["outputs"][name]
        for info in states.values():
            section = info["standing"] if name.startswith("standing") else info
            if name == "lattice-drill":
                section = info["lattice"]
            require(any(o["outpoint"] == output["outpoint"] and o["state"] == state for o in section[group]),
                    f"{name} must be {state} at setup")
    m5_overview(facts, "m1-overview", C0, height=height)
    address = m5_address(facts, "m1-address", C0)
    coins = m5_fund(facts, "m1-funding", address, "0.003", 2)
    m5_mine_payments(facts, "m1-funding", coins)
    for leaf in (ML, SLH):
        label = f"m1-{leaf}"
        to = node_address()
        answer = m5_step(facts, label, "send", v2=True, to=to, amount="0.001", only_slh=leaf == SLH)
        plan = answer["plan"]
        inputs = check_leaves(plan, {C0: leaf})
        require(plan["send"] == 100_000 and plan["send"] < coins[0]["sats"]
                and any(tx_outpoint(i["coin"]) in {tx_outpoint(c) for c in coins} for i in inputs),
                f"{label}: expected a payment smaller than one funding coin")
        require(plan["v2"]["only_slh"] is (leaf == SLH), f"{label}: expected the requested only_slh setting")
        if leaf == ML:
            require(plan["v2"]["change_template"] == C0 and plan["change"] > 0, "m1 requires c0-pq2 change")
        tx = m5_confirm(facts, label, answer["send"], to, plan)
        require(input_outpoints(tx) == {tx_outpoint(i["coin"]) for i in inputs},
                f"{label}: the mined payment must spend the planned inputs")
    facts["m1-end"] = tip()
    require(facts["m1-end"] < net["h5"] + MARGIN - 1, "m1 crossed the lower gate boundary")


def m2(net, facts):
    """Issuance switches from c0-pq2 to e4-hybrid3 at H5 + 6."""
    opening = net["h5"] + MARGIN
    mine_to(opening - 1)
    m5_tip(net, facts, "m2-below-tip", opening - 1)
    m5_address(facts, "m2-below-address", C0)
    mine(1)
    m5_tip(net, facts, "m2-open-tip", opening)
    m5_overview(facts, "m2-open-overview", E4, height=opening)
    address = m5_address(facts, "m2-open-address", E4)
    coins = m5_fund(facts, "m2-funding", address, "0.03")
    m5_mine_payments(facts, "m2-funding", coins)


def m3(net, facts):
    """A reorganization closes and reopens the gate and reconfirms the e4-hybrid3 coin."""
    opening = net["h5"] + MARGIN
    facts["m3-invalidated"] = privnet.on_every_node("invalidateblock", opening)
    require(all(v["tip"] == opening - 1 for v in facts["m3-invalidated"].values()),
            "invalidation must roll every node below the gate")
    m5_tip(net, facts, "m3-below-tip", opening - 1)
    m5_overview(facts, "m3-below-overview", C0, height=opening - 1)
    m5_address(facts, "m3-below-address", C0)
    mine(2)
    m5_tip(net, facts, "m3-open-tip", opening + 1)
    view = m5_overview(facts, "m3-open-overview", E4, height=opening + 1)
    funding = RESULTS["m2"]["m2-funding"][0]
    txid = funding["txid"]
    facts["m3-confirmations"] = {n: confirmations(n, txid) for n in PAIRED_NODES}
    require(all(isinstance(c, int) and c >= 1 for c in facts["m3-confirmations"].values())
            and v2_coins(view)[E4].get(tx_outpoint(funding)) == funding["sats"],
            "the same e4-hybrid3 coin must be confirmed and in the wallet overview")


def m4(net, facts):
    """An e4-hybrid3 input takes Schnorr and its change carries H5 as nLockTime."""
    view = m5_overview(facts, "m4-overview", E4)
    c0_value = view["v2"]["templates"][C0]["spendable"]
    to = node_address()
    answer = m5_step(facts, "m4-send", "send", v2=True, amount="0.006", to=to)
    plan = answer["plan"]
    funding = RESULTS["m2"]["m2-funding"][0]
    require(view["v2"]["complete"] and plan["send"] == 600_000 and plan["send"] > c0_value,
            "m4 must need an e4-hybrid3 input")
    check_leaves(plan, {C0: ML, E4: "schnorr"})
    require_input(plan, E4, "schnorr", funding)
    require(plan["v2"]["change_template"] == E4 and plan["change"] > 0, "m4 must create e4-hybrid3 change")
    tx = m5_confirm(facts, "m4-send", answer["send"], to, plan)
    require(tx["locktime"] == net["h5"] and tx_outpoint(funding) in input_outpoints(tx),
            "the mined transaction must spend the e4-hybrid3 coin with nLockTime H5")
    require(any(o["scriptPubKey"].get("address") == plan["v2"]["change_address"] for o in tx["vout"]),
            "the mined payment must contain the planned change output")


def one_source(facts, label):
    view = m5_overview(facts, f"{label}-overview", C0, blocked=("one_source",))
    m5_address(facts, f"{label}-address", C0)
    plan = m5_step(facts, f"{label}-plan", "plan", v2=True, amount="0.006", to=node_address())["ok"]
    require(plan["send"] > view["v2"]["templates"][C0]["spendable"],
            f"{label}: the payment must need an e4-hybrid3 coin")
    check_leaves(plan, {C0: ML, E4: SLH})
    require_input(plan, E4, SLH)


def m5(net, facts):
    """One source can spend e4-hybrid3 through SLH-DSA only, and an old source closes the gate."""
    deployed = net.get("deployed_limits", False)
    privnet.stop_sites("A")
    try:
        facts["m5-stopped-state"] = poll_sites("A", lambda status, body: status == 0, deployed)
        one_source(facts, "m5-stopped")
    finally:
        privnet.start_sites(net, "A")
    m5_overview(facts, "m5-started-overview", E4)
    facts["m5-gate-fail"] = privnet.gate("fail-state")
    try:
        require(facts["m5-gate-fail"]["fail_state"] is True, "RPC gate did not switch to failure")
        facts["m5-failed-state"] = poll_sites("A", lambda status, body: status == 503, deployed)
        one_source(facts, "m5-gated")
    finally:
        facts["m5-gate-unfail"] = privnet.gate("unfail-state")
    require(facts["m5-gate-unfail"]["fail_state"] is False, "RPC gate did not recover")
    m5_tip(net, facts, "m5-recovered-tip", tip())
    m5_overview(facts, "m5-recovered-overview", E4)
    facts["m5-n3-tripwires"] = cli("n3", "gettripwireinfo")
    require(facts["m5-n3-tripwires"].get("standing") is None, "site C's node must omit standing rules")
    m5_overview(facts, "m5-ac-overview", C0, blocked=("source_not_upgraded", "not_listed"), config="wallet-ac.json")
    m5_address(facts, "m5-ac-address", C0, config="wallet-ac.json")


def m5_move(net, facts, label, kind, address, coins, template, leaf=None, **args):
    answer = m5_step(facts, label, "move", confirm=True, address=address, **{"from": kind}, **args)
    plan = answer["plan"]
    expected = {tx_outpoint(coin) for coin in coins}
    require(plan["from"] == kind and plan["move_to"]["template"] == template
            and plan["inputs"] == len(expected) and plan["left"] == 0 and not plan["truncated"],
            f"{label}: expected to move all confirmed inputs to {template}")
    if leaf is not None:
        require(plan["signature"] == leaf, f"{label}: expected {leaf}")
    tx = m5_confirm(facts, label, answer["send"], plan["to"], plan)
    require(input_outpoints(tx) == expected, f"{label}: the move did not spend exactly the source coins")
    if template == E4:
        require(tx["locktime"] == net["h5"], f"{label}: expected nLockTime H5")


def m6(net, facts):
    """Moves empty the three fixed addresses and the old pq2 address into e4-hybrid3."""
    view = m5_overview(facts, "m6-overview", E4)
    accounts = {a["kind"]: a["address"] for a in view["accounts"]}
    pq2_address = m5_step(facts, "m6-pq2-address", "address")["address"]["ok"]["address"]
    funded = {}
    for kind in ("schnorr", ML, "mixed", "pq2"):
        address = pq2_address if kind == "pq2" else accounts[kind]
        funded[kind] = m5_fund(facts, f"m6-fund-{kind}", address, "0.003")
    m5_mine_payments(facts, "m6-funding", [c for coins in funded.values() for c in coins])
    for kind, leaf in (("schnorr", None), (ML, None), ("mixed", ML), ("pq2", SLH)):
        coins = funded[kind]
        m5_move(net, facts, f"m6-move-{kind}", kind, coins[0]["address"], coins, E4, leaf)
    after = m5_overview(facts, "m6-empty-overview", E4)
    old = {a["kind"]: a for a in after["accounts"]}
    for kind in ("schnorr", ML, "mixed"):
        a = old[kind]
        require(a["complete"] and a["coins"] == a["spendable"] == a["incoming"] == a["pending"] == 0,
                f"{kind} still has coins")
    require(after["pq2"]["complete"] and all(a["address"] != pq2_address or
            (a["complete"] and not a["coins"] and a["spendable"] == a["incoming"] == a["pending"] == 0)
            for a in after["pq2"]["addresses"]), "the old pq2 address still has coins")


def scan_finished(answer):
    result = answer["scan"]["ok"]
    require(answer["seconds"] >= 0, "scan did not report its duration")
    return result


def old_coins(facts, label, view, *, require_complete=True):
    # The overview lists each pq2 coin, but exposes only totals for the fixed addresses.
    accounts = {a["kind"]: a for a in view["accounts"]}
    addresses = [a["address"] for a in accounts.values()]
    scan = cli("n1", "scantxoutset", "start", json.dumps([f"addr({a})" for a in addresses]))
    facts[label] = scan
    require(scan["success"] is True and scan["height"] == view["chain"]["tip"],
            f"{label}: expected a node inventory at the wallet tip")
    scripts = {kind: cli("n1", "validateaddress", a["address"])["scriptPubKey"] for kind, a in accounts.items()}
    fixed = {}
    for kind, a in accounts.items():
        coins = {tx_outpoint(c): round(c["amount"] * 100_000_000) for c in scan["unspents"]
                 if c["scriptPubKey"] == scripts[kind]}
        require((not require_complete or a["complete"])
                and a["coins"] == len(coins) and a["spendable"] == sum(coins.values()),
                f"{label}: fixed account {kind} differs from the node inventory")
        fixed[kind] = (a["address"], coins)
    pq2_view = view["pq2"]
    require(pq2_view is not None and (not require_complete or pq2_view["complete"]),
            f"{label}: incomplete pq2 view")
    pq2_coins = {tx_outpoint(c): c["sats"] for a in pq2_view["addresses"]
                 for c in a["coins"] if c["height"] is not None}
    return fixed, pq2_coins


def m7(net, facts):
    """Recovery finds the same coins, and a timed version 2 payment confirms."""
    view = m5_overview(facts, "m7-funding-overview", E4)
    accounts = {a["kind"]: a["address"] for a in view["accounts"]}
    kinds = ("schnorr", ML, "mixed")
    pq2_address = m5_step(facts, "m7-pq2-address", "address")["address"]["ok"]["address"]
    payments = []
    for kind in (*kinds, "pq2"):
        address = pq2_address if kind == "pq2" else accounts[kind]
        payments.extend(m5_fund(facts, f"m7-fund-{kind}", address, "0.003"))
    m5_mine_payments(facts, "m7-funding", payments)
    restored = {"wallet": "wallet-restored", "restore": True}
    scan_finished(m5_step(facts, "m7-v2-scan", "v2_scan", **restored))
    scan_finished(m5_step(facts, "m7-pq2-scan", "scan", **restored))
    # Each step opens the wallet again, and the first refresh can report incomplete version 2
    # and pq2 views after restore. Record completeness for evidence and check the coins below.
    recovered = m5_overview(facts, "m7-restored", E4, **restored)
    created = m5_overview(facts, "m7-created", E4)
    a, b = v2_coins(recovered), v2_coins(created)
    require(created["v2"]["complete"], "the created wallet's version 2 view must be complete")
    require(set(a) == {C0, E2, E4} and a == b and bool(b[E4]), "the two version 2 coin inventories must match")
    fixed, pq2 = old_coins(facts, "m7-created-fixed", created)
    require(all(fixed[kind][1] for kind in kinds) and pq2, "each old account must have confirmed coins")
    require(old_coins(facts, "m7-restored-fixed", recovered, require_complete=False) == (fixed, pq2),
            "the two old account inventories must match")
    to = node_address()
    answer = m5_step(facts, "m7-timed-send", "timed_send", v2=True, amount="0.0005", to=to)
    require("ok" in answer["overview"] and answer["overview"]["ok"]["problem"] is None,
            "the timed refresh must return an overview without a problem")
    require(all(answer[key] >= 0 for key in ("refresh_seconds", "plan_seconds", "confirm_seconds"))
            and answer["plan"]["send"] == 50_000, "expected the version 2 payment and all three timings")
    plan_inputs(answer["plan"])
    m5_confirm(facts, "m7-timed-send", answer["send"], to, answer["plan"])


def standing_states(net, facts, label, ec_disabled, mldsa_disabled):
    states = {n: cli(n, "gettripwireinfo") for n in PAIRED_NODES}
    facts[label] = states
    for info in states.values():
        standing = info["standing"]
        require(standing["height"] == net["h5"], f"{label}: wrong standing height")
        for group, name, disabled in (("ec", "standing-0", ec_disabled), ("mldsa", "standing-1", mldsa_disabled)):
            wires = standing[f"{group}_tripwires"]
            require(standing[f"{group}_disabled_next_block"] is disabled and len(wires) == 1
                    and wires[0]["outpoint"] == net["outputs"][name]["outpoint"]
                    and wires[0]["state"] == ("missing" if disabled else "unspent"),
                    f"{label}: unexpected standing {group} state")


def check_probe(facts, label, probe, allowed):
    replies = {}
    facts[label] = replies
    for node in PAIRED_NODES:
        reply = cli(node, "testmempoolaccept", json.dumps([probe["hex"]]))[0]
        replies[node] = reply
        require(reply["txid"] == probe["txid"] and reply["allowed"] is allowed,
                f"{label}: unexpected {node} verdict for held transaction")


def standing_fallback(net, facts, label, wire, first_leaf, next_leaf, *, wallet="wallet-created"):
    address = m5_address(facts, f"{label}-address", E4, wallet=wallet)
    coins = m5_fund(facts, f"{label}-funding", address, "0.003", 13)
    m5_mine_payments(facts, f"{label}-funding", coins)
    signal = path("signal")
    os.makedirs(signal, exist_ok=True)
    ready, go = (os.path.join(signal, name) for name in ("held-ready", "held-go"))
    for filename in (ready, go):
        if os.path.exists(filename):
            os.remove(filename)
    to = node_address()
    with ThreadPoolExecutor(max_workers=1) as worker:
        run = worker.submit(step, "held", f"{label}-held", wallet=wallet, signal=signal, v2=True, amount="all", to=to)
        try:
            for _ in range(3000):
                if os.path.exists(ready) or run.done():
                    break
                time.sleep(0.2)
            if run.done():
                facts[f"{label}-held"] = run.result()
            require(os.path.exists(ready), f"{label}: the wallet did not hold a signed transaction")
            probe_file = path(wallet, "held-probe.json")
            with open(probe_file) as f:
                probe = json.load(f)
            os.remove(probe_file)
            check_probe(facts, f"{label}-accepted-before", probe, True)
            standing_states(net, facts, f"{label}-standing-before", wire == "standing-1", False)
            before = tip()
            spent = privnet.tripwire(wire)
            facts[f"{label}-tripwire"] = spent
            require(spent["height"] == before + 1, f"{label}: the tripwire must be mined in one new block")
            m5_confirmed(facts, f"{label}-tripwire-confirmations", [spent["txid"]])
            standing_states(net, facts, f"{label}-standing-after", True, wire == "standing-1")
            m5_tip(net, facts, f"{label}-tripwire-tip", spent["height"])
            check_probe(facts, f"{label}-refused-after", probe, False)
        finally:
            with open(go, "w") as f:
                f.write("go\n")
        answer = run.result()
    facts[f"{label}-held"] = answer
    plan = answer["plan"]
    inputs = check_leaves(plan, {C0: ML, E4: first_leaf})
    e4_count = sum(i["template"] == E4 for i in inputs)
    require(0 < e4_count <= 12 and plan["v2"]["fallback_size"] <= 100_000 and plan["left"] >= 1,
            f"{label}: held plan did not respect the fallback size and input limits")
    if next_leaf == SLH:
        require(e4_count == 12, f"{label}: expected the largest e4-hybrid3 plan")
    original = answer["send"]["ok"]
    require(original["txid"] == probe["txid"] and original["result"]["kind"] == "rejected"
            and original["rebuild_error"] is None, f"{label}: wallet must report the held spend refused with a rebuild")
    rebuilt = original["rebuilt"]
    rebuilt_inputs = check_leaves(rebuilt, {C0: ML, E4: next_leaf})
    chosen = {tx_outpoint(i["coin"]): (i["template"], i["coin"]["sats"]) for i in inputs}
    require(chosen == {tx_outpoint(i["coin"]): (i["template"], i["coin"]["sats"]) for i in rebuilt_inputs},
            f"{label}: the rebuild must keep the same coins")
    require(rebuilt["v2"]["fallback_size"] <= 100_000 and rebuilt["size"] <= 100_000,
            f"{label}: the rebuild must fit the size limit")
    tx = m5_confirm(facts, f"{label}-rebuilt", answer["rebuilt_send"], to, rebuilt)
    require(input_outpoints(tx) == set(chosen), f"{label}: the confirmed rebuild must spend those same coins")
    absent = {n: cli(n, "getrawtransaction", original["txid"], 1, check=False) for n in PAIRED_NODES}
    facts[f"{label}-original-after-rebuild"] = absent
    require(all(isinstance(reply, tuple) and reply[0] != 0 for reply in absent.values()),
            f"{label}: the rejected transaction must stay absent from both nodes")


def m8(net, facts):
    """Spending standing-0 changes the e4-hybrid3 leaf from Schnorr to ML-DSA-44."""
    standing_fallback(net, facts, "m8", "standing-0", "schnorr", ML)
    # The refusal blocks later plans once its coins are gone: this network cannot prove the rebuild.
    answer = m5_step(facts, "m8-later-plan", "plan", v2=True, amount="all", to=node_address())
    require(answer == {"error": "coins_changed"}, "m8-later-plan: expected coins_changed after the unproven rebuild")


def m9(net, facts):
    """Spending standing-1 forces the largest SLH-DSA rebuild and c0-pq2 still takes ML-DSA-44."""
    # Restore the same words without m8's refusal, which this network cannot settle with a proof.
    restored = {"wallet": "wallet-m9", "restore": True}
    scan_finished(m5_step(facts, "m9-v2-scan", "v2_scan", **restored))
    scan_finished(m5_step(facts, "m9-pq2-scan", "scan", **restored))
    standing_fallback(net, facts, "m9", "standing-1", ML, SLH, wallet=restored["wallet"])
    # The held refusal stays in wallet-m9 and this network cannot prove its rebuild.
    wallet = "wallet-restored"
    address = m5_address(facts, "m9-ac-address", C0, wallet=wallet, config="wallet-ac.json")
    coins = m5_fund(facts, "m9-c0-funding", address, "0.003")
    m5_mine_payments(facts, "m9-c0-funding", coins)
    to = node_address()
    answer = m5_step(facts, "m9-c0-send", "send", wallet=wallet, v2=True, amount="all", to=to)
    check_leaves(answer["plan"], {C0: ML, E4: SLH})
    require_input(answer["plan"], E4, SLH)
    require_input(answer["plan"], C0, ML, coins[0])
    tx = m5_confirm(facts, "m9-c0-send", answer["send"], to, answer["plan"])
    require(tx_outpoint(coins[0]) in input_outpoints(tx), "the mined spend must include the c0-pq2 coin")


def m10(net, facts):
    """Opting in requires a scan, issues e2-pq2 and spends it through SLH-DSA."""
    # Keep using m7's copy, which has no held refusal that needs a proof this network cannot supply.
    wallet = "wallet-restored"
    require("ok" in m5_step(facts, "m10-enable", "v2_e2pq2", wallet=wallet, enabled=True), "could not enable e2-pq2")
    passed = False
    try:
        address = m5_address(facts, "m10-address", E2, wallet=wallet, e2pq2=True)
        require("ok" in (facts["m10-address"]["scan"] or {}), "e2-pq2 issuance must follow a scan")
        coins = m5_fund(facts, "m10-funding", address, "0.003")
        m5_mine_payments(facts, "m10-funding", coins)
        to = node_address()
        answer = m5_step(facts, "m10-send", "send", wallet=wallet, v2=True, amount="all", to=to)
        check_leaves(answer["plan"], {C0: ML, E2: SLH, E4: SLH})
        require_input(answer["plan"], E2, SLH, coins[0])
        tx = m5_confirm(facts, "m10-send", answer["send"], to, answer["plan"])
        require(tx_outpoint(coins[0]) in input_outpoints(tx), "the mined spend must include the e2-pq2 coin")
        passed = True
    finally:
        try:
            require("ok" in m5_step(facts, "m10-disable", "v2_e2pq2", wallet=wallet, enabled=False), "could not disable e2-pq2")
        except (Exception, SystemExit) as error:
            if passed:
                raise
            facts["m10-disable-error"] = str(error) or type(error).__name__
    view = m5_overview(facts, "m10-disabled-overview", wallet=wallet)
    require(view["v2"]["e2pq2"] is False, "e2-pq2 must stay disabled after reopening the wallet")


def m11(net, facts):
    """A backup code opens version 2 and can pay and move from its fixed SLH1 address."""
    legacy = {"wallet": "wallet-legacy", "legacy": True}
    scan_finished(m5_step(facts, "m11-scan", "v2_scan", **legacy))
    view = m5_overview(facts, "m11-overview", E4, **legacy)
    address = next(a["address"] for a in view["accounts"] if a["kind"] == "slh1")
    template = view["v2"]["template"]
    m5_address(facts, "m11-v2-address", template, **legacy)
    coins = m5_fund(facts, "m11-funding", address, "0.003", 2)
    m5_mine_payments(facts, "m11-funding", coins)
    to = node_address()
    answer = m5_step(facts, "m11-send", "plan_account", kind="slh1", confirm=True, amount="0.001", to=to, **legacy)
    plan = answer["plan"]
    require(plan["from"] == "slh1" and plan["signature"] == SLH and plan["send"] == 100_000 and plan["to"] == to,
            "expected a fixed SLH1 payment to the node")
    tx = m5_confirm(facts, "m11-send", answer["send"], to, plan)
    spent = input_outpoints(tx)
    original = {tx_outpoint(c) for c in coins}
    require(bool(spent) and spent <= original, "fixed payment must spend coins of the funded SLH1 address")
    rest = [c for c in coins if tx_outpoint(c) not in spent]
    rest.extend({"txid": tx["txid"], "vout": o["n"]} for o in tx["vout"] if o["scriptPubKey"].get("address") == address)
    require(bool(rest), "there must be SLH1 coins left to move")
    m5_move(net, facts, "m11-move", "slh1", address, rest, template, SLH, **legacy)


M5_CHECKS = {"m1": m1, "m2": m2, "m3": m3, "m4": m4, "m5": m5, "m6": m6,
             "m7": m7, "m8": m8, "m9": m9, "m10": m10, "m11": m11}


def main():
    if not WALLET_SRC:
        raise SystemExit("set PRIVNET_WALLET_SRC")
    net = privnet.network()
    m5 = net.get("m5", False)
    table = M5_CHECKS if m5 else CHECKS
    wanted = list(table) if sys.argv[1:] == ["all"] else sys.argv[1:]
    for name in wanted:
        if name not in table:
            raise SystemExit(f"check {name} is not available in {'M5' if m5 else 'M4'} mode")
    if os.path.exists(evidence("results.json")):
        with open(evidence("results.json")) as f:
            RESULTS.update(json.load(f))
    for name in wanted:
        if m5:
            facts = {"deployed_limits": net.get("deployed_limits", False)}
            try:
                table[name](net, facts)
            except (SystemExit, ValueError, KeyError, StopIteration, TypeError) as error:
                record(name, False, str(error) or type(error).__name__, **facts)
                raise SystemExit(1) from error
            record(name, True, table[name].__doc__, **facts)
        else:
            table[name]()


if __name__ == "__main__":
    main()
