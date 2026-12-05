// The overview: what the wallet can spend, its old and new addresses, and the network.
import { useEffect, useRef, useState } from 'preact/hooks';
import type { AccountView, Chain, FixedKind, Kind, Overview as OverviewData, Pq2Status, Pq2View, SendPlan, SendResult, V2Address, V2View } from '../api';
import { codeOf, core } from '../api';
import { Amount, Button, Card, Chip, CopyButton, Icon, Mono, Notice, useToast } from '../components';
import { errorText, fill, m } from '../i18n';
import { ago, amount, coins, group, shorten } from '../format';

import { ScanStatus, type ScanQueue } from '../scans';
import { ResultPanel, ReviewDialog } from './send';

export const ORDER: FixedKind[] = ['mldsa44', 'schnorr', 'mixed', 'slh1'];
export const KIND_ICON: Record<Kind, string> = { mldsa44: 'drill', schnorr: 'lock', mixed: 'leaf', slh1: 'drill', pq2: 'drill' };
export const PQ2_TONE: Record<Pq2Status, 'good' | 'accent' | 'warn'> = { protected: 'good', pending: 'accent', unprotected: 'warn' };

export function statusOf(a: AccountView, chain: Chain | null): { tone: 'good' | 'warn' | 'neutral'; text: string } {
  const s = m().status;
  if (a.shown) {
    if (a.kind === 'mixed') return { tone: 'good', text: a.path === 'mldsa44' ? s.pathMldsa44 : s.pathSchnorr };
    return { tone: 'good', text: s.ready };
  }
  if (a.kind === 'slh1') return { tone: 'neutral', text: m().overview.addressLater };
  if (a.kind === 'mldsa44') return { tone: 'warn', text: s.waitM1 };
  if (chain && chain.tripwire_height !== null && chain.tip < chain.tripwire_height + 6) return { tone: 'warn', text: s.waitM3 };
  return { tone: 'warn', text: s.waitTripwire };
}

export function Overview({ data, legacy, loading, onRetry, onSend, onReceive, onMoved, onActivity, scans }: {
  data: OverviewData | null;
  legacy: boolean;
  loading: boolean;
  onRetry: () => void;
  onSend: () => void;
  onReceive: () => void;
  onMoved: () => void;
  onActivity: () => void;
  scans: ScanQueue;
}) {
  const o = m().overview;
  const toast = useToast();
  const [skipped, setSkipped] = useState<string | null>(null);
  const [move, setMove] = useState<{ kind: Kind; address: string; plan: SendPlan } | null>(null);
  const [result, setResult] = useState<SendResult | null>(null);
  const [moveError, setMoveError] = useState<{ address: string; code: string } | null>(null);
  const moving = useRef(false);
  const moveVisible = !!move && !!data && !data.problem && data.v2.blocked !== 'rescue_seed' && (
    move.kind === 'pq2'
      ? !!data.pq2?.addresses.some((a) => a.address === move.address)
      : data.accounts.some((a) => a.shown && a.kind === move.kind && a.address === move.address)
  );
  useEffect(() => {
    if (move && !moveVisible) setMove(null);
  }, [move, moveVisible]);

  const planMove = async (kind: Kind, address: string) => {
    if (moving.current || move) return;
    moving.current = true;
    setMoveError(null);
    try {
      const plan = await core.v2PlanMove(kind, kind === 'pq2' ? address : undefined);
      setMove({ kind, address, plan });
    } catch (err) {
      setMoveError({ address, code: codeOf(err) });
    } finally {
      moving.current = false;
    }
  };
  if (!data) return <div class="page"><div class="skeleton-hero" /><div class="skeleton-card" /></div>;
  if (data.problem) {
    const key = `problem_${data.problem}` as keyof ReturnType<typeof m>['overview'];
    return (
      <div class="page">
        <Notice tone="bad">
          <strong>{o.problemTitle}</strong>
          <p>{(o[key] as string) ?? o.problem_unreachable}</p>
          <div class="notice-actions"><Button size="sm" icon="refresh" busy={loading} onClick={onRetry}>{m().common.retry}</Button></div>
        </Notice>
      </div>
    );
  }
  if (result) {
    return <div class="page narrow"><ResultPanel result={result} onAgain={() => setResult(null)} onActivity={onActivity} /></div>;
  }
  const shown = data.accounts.filter((a) => a.shown);
  const pq2 = data.pq2;
  const v2 = data.v2;
  const balances = [...shown, ...(pq2 ? [pq2] : []), ...Object.values(v2.templates)];
  const available = balances.reduce((s, a) => s + (a?.spendable ?? 0), 0);
  const incoming = balances.reduce((s, a) => s + (a?.incoming ?? 0), 0);
  const outgoing = balances.reduce((s, a) => s + (a?.pending ?? 0), 0);
  const complete = data.accounts.every((a) => a.complete) && (pq2?.complete ?? true) && v2.complete;
  const wallet = data.accounts.find((a) => a.kind === 'schnorr')?.address;
  const promptKey = wallet ? 'ark0-wallet.move-prompt.' + wallet : null;
  const mayMove = v2.blocked !== 'rescue_seed';
  const mayPrompt = mayMove && (shown.some((a) => a.spendable > 0) || !!(pq2?.spend_allowed && pq2.addresses.some((a) => a.spendable > 0)));
  const showPrompt = mayPrompt && promptKey && skipped !== promptKey && localStorage.getItem(promptKey) !== 'skip';
  const skip = () => {
    if (!promptKey) return;
    localStorage.setItem(promptKey, 'skip');
    setSkipped(promptKey);
  };
  const sorted = ORDER.map((k) => data.accounts.find((a) => a.kind === k)).filter((a): a is AccountView => !!a);

  return (
    <div class="page">
      <section class="balance">
        <div class="balance-main">
          <span class="eyebrow">{o.available}</span>
          <Amount sats={available} size="xl" />
          <div class="balance-sub">
            {incoming > 0 && <Chip tone="accent" dot>{fill(o.incoming, { amount: amount(incoming) })}</Chip>}
            {outgoing > 0 && <Chip tone="neutral" dot>{fill(o.outgoing, { amount: amount(outgoing) })}</Chip>}
            {!complete && <Chip tone="warn">{o.incomplete}</Chip>}
          </div>
        </div>
        <div class="balance-actions">
          <Button kind="primary" size="lg" icon="send" onClick={onSend}>{m().nav.send}</Button>
          <Button kind="secondary" size="lg" icon="receive" onClick={onReceive}>{m().nav.receive}</Button>
          <Button kind="ghost" size="lg" icon="drop" onClick={() => openFaucet(v2.current_address ?? undefined, toast)}>{m().common.faucet}</Button>
        </div>
      </section>

      {legacy && <LegacyNotice />}
      {available === 0 && incoming === 0 && <Notice tone="info">{o.noCoinsYet}</Notice>}

      {showPrompt && (
        <section class="card stack" id="move-prompt">
          <h3>{m().move.promptTitle}</h3>
          <p>{m().move.promptBody}</p>
          <div class="row-actions">
            <Button id="show-old-addresses" onClick={() => {
              document.getElementById('old-addresses')?.focus();
              document.getElementById('old-addresses')?.scrollIntoView();
            }}>{m().move.promptShow}</Button>
            <Button id="skip-move-prompt" kind="ghost" onClick={skip}>{m().move.promptSkip}</Button>
          </div>
        </section>
      )}
      <V2Card v2={v2} scans={scans} />

      <section class="card accounts" id="old-addresses" tabIndex={-1}>
        <header class="card-head"><h3>{m().old.title}</h3></header>
        <div class="card-pad"><p class="muted small">{m().old.lead}</p></div>
        <ul class="account-list">
          {sorted.map((a) => <AccountRow key={a.kind} account={a} chain={data.chain}
            moveError={moveError?.address === a.address ? moveError.code : undefined}
            onMove={mayMove && a.shown && a.spendable > 0 ? () => planMove(a.kind, a.address) : undefined} />)}
        </ul>
      </section>

      {pq2 && <Pq2Card pq2={pq2} scans={scans} moveError={moveError} onMove={mayMove ? planMove : undefined} />}
      {move && moveVisible && (
        <ReviewDialog key={move.plan.id} plan={move.plan} all={false} moveFrom={move.address}
          onClose={() => setMove(null)} onSent={(answer) => {
            setMove(null);
            setResult(answer);
            onMoved();
          }} />
      )}
      {data.chain && <NetworkCard chain={data.chain} fetched={data.fetched} />}
    </div>
  );
}

function V2Card({ v2, scans }: { v2: V2View; scans: ScanQueue }) {
  const v = m().v2;
  const templates = Object.entries(v2.templates);
  const scanning = scans.active?.kind === 'v2' || scans.jobs.v2?.retryAt === 0 || !!scans.jobs.v2?.error;
  return (
    <Card title={v.cardTitle}>
      <p class="muted small">{v.cardLead}</p>
      {!templates.some(([, view]) => view?.addresses.length) && <p class="muted small">{v.noCoins}</p>}
      {templates.map(([template, view]) => view && view.addresses.length > 0 && (
        <section key={template} data-v2-template={template}>
          <h4>{template}</h4>
          <div class="row-actions">
            <Amount sats={view.spendable} />
            {view.incoming > 0 && <Chip tone="accent">{fill(m().overview.incoming, { amount: amount(view.incoming) })}</Chip>}
            {view.pending > 0 && <Chip>{fill(m().overview.outgoing, { amount: amount(view.pending) })}</Chip>}
          </div>
          <ul class="account-list">
            {view.addresses.map((a) => <AddressRow key={a.address} address={a} label={fill(a.chain === 0 ? v.receiving : v.change, { n: a.index })} />)}
          </ul>
        </section>
      ))}
      {templates.some(([, view]) => view?.addresses.length) && <p class="faint small">{v.statusHelp}</p>}
      {!v2.complete && <p class="muted small">{v.incomplete}</p>}
      <ScanStatus queue={scans} kind="v2" needed={v2.blocked === 'scan_needed'} v2={v2} />
      {v2.blocked !== 'scan_needed' && !scanning && (
        <div class="row-actions">
          <Button id="scan-more-v2" size="sm" icon="refresh" onClick={() => scans.enqueue('v2', true)}>{m().scan.more}</Button>
          <p class="muted small">{m().scan.moreHint}</p>
        </div>
      )}
    </Card>
  );
}

function Pq2Card({ pq2, scans, moveError, onMove }: {
  pq2: Pq2View;
  scans: ScanQueue;
  moveError: { address: string; code: string } | null;
  onMove?: (kind: Kind, address: string) => void;
}) {
  const p = m().pq2;
  const needed = pq2.blocked === 'scan_needed';
  const checked = pq2.scanned.some((n) => n > 0);
  const scanning = scans.active?.kind === 'pq2' || scans.jobs.pq2?.retryAt === 0 || !!scans.jobs.pq2?.error;
  if (pq2.blocked === 'legacy' || !(pq2.addresses.length || needed || checked || scanning)) return null;
  return (
    <section class="card accounts" id="old-pq2">
      <header class="card-head"><h3>{p.title}</h3><span class="badge">{m().kinds.pq2.badge}</span></header>
      <div class="card-pad"><p class="muted small">{m().old.pq2Lead}</p></div>
      {pq2.addresses.length > 0 && (
        <>
          <ul class="account-list">
            {pq2.addresses.map((a) => <AddressRow key={a.address} address={a}
              moveError={moveError?.address === a.address ? moveError.code : undefined}
              onMove={onMove && pq2.spend_allowed && a.spendable > 0 ? () => onMove('pq2', a.address) : undefined} />)}
          </ul>
          <div class="card-pad"><p class="faint small">{p.statusHelp}</p></div>
        </>
      )}
      <div class="card-pad">
        <ScanStatus queue={scans} kind="pq2" needed={needed} />
        {checked && !needed && <p class="muted small">{fill(p.scanned, { r: pq2.scanned[0], c: pq2.scanned[1] })}</p>}
        {!needed && !scanning && <Button id="scan-more-pq2" size="sm" icon="refresh" onClick={() => scans.enqueue('pq2', true)}>{p.scanWider}</Button>}
      </div>
    </section>
  );
}

function AddressRow({ address, label, onMove, moveError }: { address: V2Address; label?: string; onMove?: () => void; moveError?: string }) {
  return (
    <li class="account" data-address={address.address}>
      <span class="kind-mark kind-mldsa44"><Icon name={KIND_ICON.pq2} size={18} /></span>
      <div class="account-main">
        {label && <strong>{label}</strong>}
        <div class="account-addr">
          <Mono class="addr-text" title={address.address}>{shorten(address.address, 14, 12)}</Mono>
          <CopyButton text={address.address} />
        </div>
        <dl class="rows compact">
          {address.coins.map((c) => (
            <div key={c.txid + ':' + c.vout}>
              <dt class="num">{coins(c.sats)}</dt>
              <dd><Chip tone={PQ2_TONE[c.status]} dot>{m().pq2[`status_${c.status}`]}</Chip></dd>
            </div>
          ))}
        </dl>
        {onMove && <Button id={`move-${address.address}`} size="sm" onClick={onMove}>{m().move.action}</Button>}
        {moveError && <MoveError code={moveError} />}
      </div>
      <div class="account-side">
        <Amount sats={address.spendable} />
        {address.incoming > 0 && <small class="muted num">+{coins(address.incoming)}</small>}
      </div>
    </li>
  );
}

/**
 * Opens the faucet in the browser with one of this wallet's addresses filled in, or with none when there is
 * no address to give; the toast says the address is there once the page has opened.
 */
export async function openFaucet(address: string | undefined, toast: (text: string, tone?: 'good' | 'bad' | 'neutral') => void) {
  try {
    await core.openPage('faucet', address);
    if (address) toast(m().common.faucetOpened, 'good');
  } catch (err) {
    toast(errorText(codeOf(err)), 'bad');
  }
}

/**
 * A wallet restored from a web wallet backup code may have a seed made from an EVM signature (the web
 * wallet's sign-in), which someone able to break that signature's curve could recompute.
 */
export function LegacyNotice() {
  const o = m().overview;
  return <Notice tone="warn"><strong>{o.legacyTitle}</strong><p>{o.legacyBody}</p></Notice>;
}

function MoveError({ code }: { code: string }) {
  return <div role="alert" data-error={code}><Notice tone="bad">{errorText(code)}</Notice></div>;
}

function AccountRow({ account, chain, onMove, moveError }: { account: AccountView; chain: Chain | null; onMove?: () => void; moveError?: string }) {
  const k = m().kinds[account.kind];
  const st = statusOf(account, chain);
  return (
    <li data-old-kind={account.kind} class={`account${account.shown ? '' : ' account-waiting'}`}>
      <span class={`kind-mark kind-${account.kind}`}><Icon name={KIND_ICON[account.kind]} size={18} /></span>
      <div class="account-main">
        <div class="account-title"><strong>{k.title}</strong><span class="badge">{k.badge}</span></div>
        <p class="account-body">{k.body}</p>
        {account.shown && moveError && <MoveError code={moveError} />}
        {account.kind === 'slh1' && <p class="muted small" data-message="old.slh1LoginNote">{m().old.slh1LoginNote}</p> }
        <div class="account-addr">
          {account.shown ? (
            <>
              <Mono class="addr-text" title={account.address}>{shorten(account.address, 14, 12)}</Mono>
              <CopyButton id={`copy-old-${account.kind}`} text={account.address} />
            </>
          ) : (
            <span class="faint small inline-icon"><Icon name="lock" size={13} />{m().overview.addressLater}</span>
          )}
        </div>
      </div>
      <div class="account-side">
        <Amount sats={account.spendable} />
        {account.incoming > 0 && <small class="muted num">+{coins(account.incoming)}</small>}
        {onMove && <Button id={`move-old-${account.kind}`} size="sm" onClick={onMove}>{m().move.action}</Button>}
        <Chip tone={st.tone} dot>{st.text}</Chip>
      </div>
    </li>
  );
}

function NetworkCard({ chain, fetched }: { chain: Chain; fetched: number }) {
  const o = m().overview;
  const tripwire = chain.ec_disabled === null ? o.tripwireUnknown : chain.ec_disabled ? o.tripwireOn : o.tripwireOff;
  const milestone = (h: number | null) => (h === null ? '—' : chain.tip >= h ? fill(o.activeFrom, { n: group(h) }) : fill(o.waitingFor, { n: group(h) }));
  return (
    <Card class="network" title={<><span class="pulse" />{m().app.network}</>} actions={<span class="faint small">{fill(o.updated, { when: ago(fetched) })}</span>}>
      <dl class="facts">
        <div><dt>{o.tip}</dt><dd class="num">{group(chain.tip)}</dd></div>
        <div><dt>{o.m1}</dt><dd>{milestone(chain.mldsa44_height)}</dd></div>
        <div><dt>{o.m3}</dt><dd>{milestone(chain.tripwire_height)} · <span class={chain.ec_disabled ? 'tone-warn' : ''}>{tripwire}</span></dd></div>
        <StandingRow chain={chain} />
        {chain.lattice_height !== null && <div><dt>{m().pq2.network}</dt><dd>{milestone(chain.lattice_height + 6)}</dd></div>}
      </dl>
    </Card>
  );
}

function StandingRow({ chain }: { chain: Chain }) {
  const o = m().overview;
  const height = chain.standing_height;
  if (chain.m5_listed !== true || height === null) {
    return <div data-m5="not-listed"><dt>{o.m5}</dt><dd>{o.m5NotListed}</dd></div>;
  }
  if (chain.tip < height) return <div data-m5="waiting"><dt>{o.m5}</dt><dd>{fill(o.m5From, { n: group(height) })}</dd></div>;
  const state = chain.standing_tip === null || chain.standing_ec_disabled === null || chain.standing_mldsa_disabled === null
    ? o.m5Unknown
    : fill(o.m5State, {
      ec: chain.standing_ec_disabled ? o.m5Disabled : o.m5Enabled,
      ml: chain.standing_mldsa_disabled ? o.m5Disabled : o.m5Enabled,
    });
  return <div data-m5="active"><dt>{o.m5}</dt><dd>{fill(o.m5InEffect, { n: group(height) })}<br />{state}</dd></div>;
}
