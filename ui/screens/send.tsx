// Sending: choose an address, a destination and an amount; the core plans it, the user reviews the plan,
// and only that plan is signed and sent. Beside the form, what the chosen address's signature costs.
import { useLayoutEffect, useRef, useState } from 'preact/hooks';
import { codeOf, core, type AppInfo, type Kind, type PaymentSource, type V2PlanView, type V2Template, type Overview, type Path, type SendPlan, type SendResult } from '../api';
import { Amount, Button, CompareBars, CopyButton, Field, Icon, Modal, Mono, Notice, useToast } from '../components';
import { errorText, fill, locale, m } from '../i18n';
import { amount as withUnit, coins, group, ms, shorten, unit, unitOfCoins } from '../format';
import { ORDER } from './overview';

export const SIGNATURE_NAME: Record<Path, string> = { mldsa44: 'ML-DSA-44 · FIPS 204', schnorr: 'Schnorr · BIP-340', slhdsa128s: 'SLH-DSA-SHA2-128s · FIPS 205' };

/** The version 2 book, a fixed address, or a single pq2 address. */
interface Source {
  key: string;
  kind: PaymentSource;
  address: string;
  spendable: number;
  path: Path | null;
}

export function Send({ data, info, onSent, onActivity, preferred }: {
  data: Overview | null;
  info: AppInfo | null;
  onSent: () => void;
  onActivity: () => void;
  preferred?: Kind;
}) {
  const v2 = data?.v2;
  const spendable = Object.values(v2?.templates ?? {}).reduce((sum, t) => sum + (t?.spendable ?? 0), 0);
  const usable: Source[] = [
    ...(v2 && !data?.problem ? [{ key: 'v2', kind: 'v2', address: '', spendable, path: null } as const] : []),
    ...ORDER.map((k) => data?.accounts.find((a) => a.kind === k))
      .filter((a): a is NonNullable<typeof a> => !!a && a.shown)
      .map((a) => ({ key: a.kind, kind: a.kind as Kind, address: a.address, spendable: a.spendable, path: a.path })),
    // pq2 addresses with coins, while pq2 may be used.
    ...(data?.pq2?.spend_allowed ? data.pq2.addresses.filter((a) => a.spendable > 0) : [])
      .map((a) => ({ key: `pq2:${a.address}`, kind: 'pq2' as Kind, address: a.address, spendable: a.spendable, path: 'slhdsa128s' as Path })),
  ];
  const [from, setFrom] = useState<string | null>(null);
  const [onlySlh, setOnlySlh] = useState(false);
  const [rebuilt, setRebuilt] = useState<'unsent' | 'refused' | null>(null);
  const planning = useRef(false);
  const active = useRef(true);
  const [leaf, setLeaf] = useState<Path>('slhdsa128s');
  const [to, setTo] = useState('');
  const [amount, setAmount] = useState('');
  const [all, setAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reviewed, setReviewed] = useState<{ plan: SendPlan; all: boolean } | null>(null);
  const [resultFromV2, setResultFromV2] = useState(false);
  const [result, setResult] = useState<SendResult | null>(null);
  const toInput = useRef<HTMLInputElement>(null);
  const toast = useToast();
  useLayoutEffect(() => () => {
    active.current = false;
  }, []);

  const afterConfirm = (answer: SendResult) => {
    setReviewed(answer.rebuilt && reviewed ? { ...reviewed, plan: answer.rebuilt } : null);
    setRebuilt(answer.rebuilt?.v2 ? (answer.txid ? 'refused' : 'unsent') : null);
    if (!answer.rebuilt) {
      setResultFromV2(reviewed?.plan.from === 'v2');
      setResult(answer);
    }
    onSent();
  };
  const closeReview = () => {
    setReviewed(null);
    setRebuilt(null);
  };
  const dialog = reviewed && <ReviewDialog key={reviewed.plan.id} plan={reviewed.plan} all={reviewed.all} rebuilt={rebuilt} onClose={closeReview} onSent={afterConfirm} />;

  if (result) {
    return (
      <div class="page narrow">
        <ResultPanel result={result} onActivity={onActivity} v2={resultFromV2}
          onAgain={() => {
            setResult(null);
            closeReview();
            setTo('');
            setAmount('');
            setAll(false);
          }} />
      </div>
    );
  }
  if (!data) return <div class="page"><div class="skeleton-card" /></div>;
  const source = usable.find((a) => a.key === from)
    ?? usable.find((a) => a.kind === preferred && a.spendable > 0)
    ?? usable.find((a) => a.spendable > 0)
    ?? usable.find((a) => a.kind !== 'v2')
    ?? usable[0];
  if (!source) return <div class="page narrow"><Notice tone="info">{m().send.nothingToSend}</Notice>{dialog}</div>;
  const pq2 = source.kind === 'pq2' ? data.pq2 : null;
  // The ML-DSA-44 leaf only when the node reports it on; otherwise the SLH-DSA leaf, the default.
  // Through ML-DSA-44 every coin of the address goes at once; when they do not fit, that leaf is not offered.
  const fits = pq2?.addresses.find((a) => a.address === source.address)?.mldsa44_fits ?? false;
  const chosen: Path | undefined = pq2 ? (leaf === 'mldsa44' && pq2.mldsa44_allowed && fits ? 'mldsa44' : 'slhdsa128s') : undefined;

  const review = async (e: Event) => {
    e.preventDefault();
    if (planning.current || reviewed || !to.trim() || (!all && !amount.trim())) return;
    planning.current = true;
    setBusy(true);
    setError(null);
    const destination = to.trim();
    const value = all ? 'all' : amount.trim();
    const submittedAll = value === 'all';
    try {
      const answer = source.kind === 'v2'
        ? await core.v2PlanSend(destination, value, onlySlh)
        : await core.planSend(source.kind, destination, value, pq2 ? source.address : undefined, chosen);
      setReviewed({ plan: answer, all: submittedAll });
    } catch (err) {
      const code = codeOf(err);
      setError(errorText(code));
      if (active.current && source.kind === 'v2' && !submittedAll && code === 'too_large') {
        try {
          const maximum = await core.v2PlanSend(destination, 'all', onlySlh);
          setError(fill(m().send.tooLargeMax, { amount: withUnit(maximum.send) }));
        } catch {
          setError(errorText(code));
        }
      }
    } finally {
      planning.current = false;
      setBusy(false);
    }
  };

  // Some webviews refuse to read the clipboard or never answer; then the field takes the keyboard paste.
  const paste = async () => {
    const text = await Promise.race([
      navigator.clipboard.readText().catch(() => null),
      new Promise<null>((r) => setTimeout(() => r(null), 1200)),
    ]);
    if (text) {
      setTo(text.trim());
    } else {
      toInput.current?.focus();
      toast(fill(m().send.pasteHint, { keys: /Mac/.test(navigator.userAgent) ? '⌘V' : 'Ctrl+V' }));
    }
  };

  return (
    <div class="page">
      <div class="send-grid">
        <form class="card form-card stack" onSubmit={review}>
          <Field label={m().send.from}>
            <div class="source-list" role="radiogroup">
              {usable.map((a) => (
                <button key={a.key} data-source={a.kind} type="button" role="radio" aria-checked={a.key === source.key} class={`source${a.key === source.key ? ' selected' : ''}`} onClick={() => setFrom(a.key)}>
                  {a.kind === 'v2' ? <span class="source-title">{m().send.fromV2}</span> : (
                  <span class="source-title">{m().kinds[a.kind].title}{a.kind === 'pq2' && <> · <Mono>{shorten(a.address, 8, 6)}</Mono></>}</span>
                  )}
                  <span class="badge">{a.kind === 'v2' ? m().send.fromV2Badge : m().kinds[a.kind].badge}</span>
                  <span class="source-amount"><Amount sats={a.spendable} /></span>
                </button>
              ))}
            </div>
          </Field>
          {source.kind === 'v2' && (
            <Field label={m().send.onlySlh} id="only-slh" hint={m().send.onlySlhHint}>
              <input id="only-slh" type="checkbox" role="switch" checked={onlySlh} onChange={(event) => setOnlySlh(event.currentTarget.checked)} />
            </Field>
          )}
          {pq2 && <LeafChoice leaf={chosen ?? 'slhdsa128s'} onLeaf={setLeaf} mldsa44Allowed={pq2.mldsa44_allowed && fits} fits={fits} mldsaDisabled={pq2.mldsa_disabled} info={info} />}
          {pq2?.change_blocked && <Notice tone="info">{m().pq2.changeBlocked}</Notice>}
          <Field label={m().send.to} id="to">
            <div class="input-wrap">
              <input ref={toInput} id="to" class="input mono" placeholder={m().send.toPlaceholder} spellcheck={false} autocomplete="off" value={to}
                onInput={(e) => setTo((e.target as HTMLInputElement).value)} />
              <button type="button" class="input-affix" onClick={paste}><Icon name="paste" size={15} />{m().send.paste}</button>
            </div>
          </Field>
          <Field label={m().send.amount} id="amount" hint={m().send.feeNote}>
            <div class="input-wrap">
              <input id="amount" class="input num" inputMode="decimal" placeholder="0.00" disabled={all} value={all ? coins(source.spendable) : amount}
                onInput={(e) => setAmount((e.target as HTMLInputElement).value)} />
              <span class="input-unit">{all ? unit(source.spendable) : unitOfCoins(amount.trim() ? Number(amount) : NaN)}</span>
              <button type="button" class={`input-affix${all ? ' on' : ''}`} onClick={() => setAll(!all)}>{m().send.max}</button>
            </div>
          </Field>
          {error && <div id="send-error" role="alert"><Notice tone="bad">{error}</Notice></div>}
          <Button id="plan-payment" kind="primary" size="lg" type="submit" busy={busy} disabled={!to.trim() || (!all && !amount.trim())} block>
            {busy ? m().send.reviewing : m().send.review}
          </Button>
        </form>
        {source.kind === 'v2' ? <V2Sizes info={info} template={v2?.template ?? null} /> : <Summary source={source} info={info} path={chosen} />}
      </div>
      {dialog}
    </div>
  );
}

/**
 * The leaf a pq2 payment goes through: SLH-DSA by default; ML-DSA-44 only when chosen and while the node
 * reports it on, and otherwise shown disabled with the reason. Each with its size per coin.
 */
function LeafChoice({ leaf, onLeaf, mldsa44Allowed, fits, mldsaDisabled, info }: {
  leaf: Path;
  onLeaf: (p: Path) => void;
  mldsa44Allowed: boolean;
  fits: boolean;
  mldsaDisabled: boolean | null;
  info: AppInfo | null;
}) {
  const p = m().pq2;
  const bytes = (path: Path) => group(info?.costs.find((c) => c.kind === 'pq2' && c.signature === path)?.signature_bytes ?? 0);
  return (
    <Field label={p.leafChoice}>
      <div class="source-list" role="radiogroup">
        <button type="button" role="radio" aria-checked={leaf === 'slhdsa128s'} class={`source${leaf === 'slhdsa128s' ? ' selected' : ''}`} onClick={() => onLeaf('slhdsa128s')}>
          <span class="source-title">{p.leafSlh}</span>
          <span class="muted small">{fill(p.leafSlhHint, { n: bytes('slhdsa128s') })}</span>
        </button>
        <button type="button" role="radio" aria-checked={leaf === 'mldsa44'} disabled={!mldsa44Allowed} class={`source${leaf === 'mldsa44' ? ' selected' : ''}`} onClick={() => onLeaf('mldsa44')}>
          <span class="source-title">{p.leafMldsa}</span>
          <span class="muted small">{mldsa44Allowed ? fill(p.leafMldsaHint, { n: bytes('mldsa44') }) : mldsaDisabled ? p.mldsaDisabled : mldsaDisabled === false && !fits ? p.mldsaTooMany : p.mldsaUnknown}</span>
        </button>
      </div>
    </Field>
  );
}

function sourceTitle(kind: PaymentSource): string {
  return kind === 'v2' ? m().send.fromV2 : m().kinds[kind].title;
}

function V2Sizes({ info, template }: { info: AppInfo | null; template: V2Template | null }) {
  const s = m().send;
  const costs = info?.v2_costs.filter((cost) => cost.template === template) ?? [];
  return (
    <aside class="card summary">
      <header class="card-head"><h3>{s.sizesTitle}</h3></header>
      {costs.map((cost) => (
        <dl key={cost.signature} class="rows compact">
          <div><dt>{s.sumSignature}</dt><dd>{SIGNATURE_NAME[cost.signature]}</dd></div>
          <div><dt>{s.sumSigSize}</dt><dd>{fill(s.bytes, { n: group(cost.signature_bytes) })}</dd></div>
          <div><dt>{s.sumTxSize}</dt><dd>{group(cost.tx_vsize)} vB / {fill(s.bytes, { n: group(cost.tx_size) })}</dd></div>
        </dl>
      ))}
      <p class="faint small">{s.sizesNote}</p>
    </aside>
  );
}

/** What a payment from the chosen address costs: its signature, the size of one input, the fee. */
function Summary({ source, info, path: chosen }: { source: Source; info: AppInfo | null; path: Path | undefined }) {
  const s = m().send;
  const path = chosen ?? source.path ?? (source.kind === 'schnorr' ? 'schnorr' : 'mldsa44');
  const cost = info?.costs.find((c) => c.kind === source.kind && c.signature === path);
  const pq = info?.costs.find((c) => c.kind === 'mldsa44');
  const classic = info?.costs.find((c) => c.kind === 'schnorr');
  return (
    <aside class="card summary">
      <header class="card-head"><h3>{s.summaryTitle}</h3></header>
      <dl class="rows compact">
        <div><dt>{s.sumSignature}</dt><dd>{SIGNATURE_NAME[path]}</dd></div>
        <div><dt>{s.sumSigSize}</dt><dd class="num">{cost ? fill(s.bytes, { n: group(cost.signature_bytes) }) : '—'}</dd></div>
        <div><dt>{s.sumTxSize}</dt><dd class="num">{cost ? `${group(cost.tx_vsize)} vB` : '—'}</dd></div>
        <div><dt>{s.sumFee}</dt><dd class="num">{cost && info ? fill(s.feeFrom, { amount: withUnit(cost.tx_vsize * info.fee_rate) }) : '—'}</dd></div>
      </dl>
      {pq && classic && (
        <div class="compare">
          <h4>{m().activity.signatureCompare}</h4>
          <CompareBars compact rows={[
            { label: 'ML-DSA-44', bytes: pq.signature_bytes, vsize: pq.tx_vsize, tone: 'accent' },
            { label: 'Schnorr', bytes: classic.signature_bytes, vsize: classic.tx_vsize, tone: 'neutral' },
          ]} />
        </div>
      )}
      <p class="summary-note"><Icon name="lock" size={14} />{s.localSigning}</p>
      <p class="faint small">{s.sumNote}</p>
    </aside>
  );
}

export function ReviewDialog({ plan, all, moveFrom, rebuilt, onClose, onSent }: {
  plan: SendPlan;
  all: boolean;
  moveFrom?: string;
  rebuilt?: 'unsent' | 'refused' | null;
  onClose: () => void;
  onSent: (r: SendResult) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const s = m().send;
  const confirming = useRef(false);
  const move = plan.move_to;
  const fromAddress = plan.pq2?.address ?? moveFrom;
  const confirm = async () => {
    if (confirming.current) return;
    confirming.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await core.confirmSend(plan.id, locale());
      // The parent may show another plan (a rebuild) in its place: this one is no longer busy.
      setBusy(false);
      onSent(result);
    } catch (err) {
      setBusy(false);
      // Cancelling the system dialog drops the plan; the form stays as it was, for another review.
      if (codeOf(err) === 'cancelled') onClose();
      else setError(errorText(codeOf(err)));
    } finally {
      confirming.current = false;
    }
  };
  return (
    <Modal title={move ? m().move.reviewTitle : s.reviewTitle} onClose={busy ? () => {} : onClose}
      footer={<>
        <Button kind="ghost" onClick={onClose} disabled={busy}>{m().common.cancel}</Button>
        <Button id="confirm-plan" kind="primary" icon="check" busy={busy} onClick={confirm}>{busy ? s.signing : s.confirm}</Button>
      </>}>
      {rebuilt && <div data-rebuilt={rebuilt}><Notice tone="warn">{fill(rebuilt === 'unsent' ? s.rebuiltUnsent : s.rebuiltRefused, { leaf: SIGNATURE_NAME[plan.v2?.leaves['e4-hybrid3'] ?? plan.signature] })}</Notice></div>}
      <div class="review-amount" data-plan-amount={plan.send}>
        <span class="eyebrow">{s.rowAmount}</span>
        <Amount sats={plan.send} size="lg" />
      </div>
      <dl class="rows" data-plan-fee={plan.fee}>
        {move ? <div><dt>{m().move.rowFrom}</dt><dd>{sourceTitle(plan.from)}{fromAddress && <div><Mono class="break">{fromAddress}</Mono></div>}</dd></div>
          : plan.from === 'v2' ? <div><dt>{s.rowFrom}</dt><dd>{m().send.fromV2}</dd></div> : (
        <div><dt>{s.rowFrom}</dt><dd>{m().kinds[plan.from].title}{plan.pq2 && <> · <Mono class="break">{plan.pq2.address}</Mono></>}</dd></div>
        )}
        <div data-plan-to><dt>{move ? m().move.rowTo : s.rowTo}</dt><dd><Mono class="break">{plan.to}</Mono>
          {move && <div data-move-template={move.template} data-move-index={move.index}>{fill(m().move.toDetail, { template: move.template, index: move.index })}</div>}
        </dd></div>
        <div><dt>{s.rowFee}</dt><dd>{withUnit(plan.fee)} <span class="muted">· {plan.fee_rate} sat/vB</span></dd></div>
        {plan.change > 0 && <div><dt>{s.rowChange}</dt><dd>{withUnit(plan.change)}</dd></div>}
        {plan.v2 ? <V2ReviewRows view={plan.v2} /> : (
        <div><dt>{s.rowSignature}</dt><dd>{SIGNATURE_NAME[plan.signature]}{plan.pq2 && <span class="muted"> · {fill(m().pq2.witness, { n: group(plan.pq2.witness_bytes) })}</span>}</dd></div>
        )}
        <div><dt>{s.rowSize}</dt><dd class="num">{group(plan.vsize)} vB <span class="muted">· {group(plan.size)} B</span></dd></div>
        <div><dt>{s.rowInputs}</dt><dd class="num">{plan.inputs}</dd></div>
      </dl>
      {move && plan.pq2 && <Notice>{m().move.slhOnly}</Notice>}
      {plan.v2 && plan.v2.fallback_size > plan.size && <Notice>{fill(s.fallbackSize, { n: group(plan.v2.fallback_size) })}</Notice>}
      {plan.v2?.change_blocked && !plan.v2.change_address && (
        <div data-change-blocked={plan.v2.change_blocked}><Notice>{fill(s.noChange, { reason: s[`noChange_${plan.v2.change_blocked}`] })}</Notice></div>
      )}
      {plan.pq2?.change_blocked_reason && !plan.pq2.change_address && !move && <Notice>{fill(s.noChange, { reason: s[`noChange_${plan.pq2.change_blocked_reason}`] })}</Notice>}
      {plan.pq2?.rebuilt_from === '' && <Notice tone="warn">{m().pq2.rebuiltBefore}</Notice>}
      {plan.pq2?.rebuilt_from && <Notice tone="warn">{m().pq2.rebuiltRefused}</Notice>}
      {plan.pq2?.several_coins && plan.signature === 'mldsa44' && <Notice tone="info">{fill(m().pq2.severalCoins, { n: plan.inputs })}</Notice>}
      {!move && plan.pq2 && plan.pq2.staying_coins > 0 && <Notice tone="info">{fill(m().pq2.staying, { n: plan.pq2.staying_coins, amount: withUnit(plan.pq2.staying_sats) })}</Notice>}
      {plan.pq2?.change_address && <Notice tone="info">{m().pq2.changeTo}</Notice>}
      {!move && plan.pq2 && plan.signature !== 'mldsa44' && !plan.pq2.mldsa44_allowed && (
        <p class="faint small">{plan.pq2.mldsa44_reason === 'disabled' ? m().pq2.mldsaDisabled : plan.pq2.mldsa44_reason === 'too_many_coins' ? m().pq2.mldsaTooMany : m().pq2.mldsaUnknown}</p>
      )}
      {plan.to_self && <Notice tone="info">{s.toSelf}</Notice>}
      {plan.left > 0 && <Notice tone="warn">{fill(move ? m().move.left : s.leftOut, { n: plan.left })}</Notice>}
      {(all || move) && plan.truncated && <div data-message="send.truncatedAll"><Notice tone="warn">{s.truncatedAll}</Notice></div>}
      {plan.went_out && <Notice tone="warn">{plan.went_out_mined ? s.wentOutMined : s.wentOut}</Notice>}
      {plan.unclear_elsewhere && <Notice tone="warn">{plan.elsewhere_mined ? s.minedElsewhere : s.unclearElsewhere}</Notice>}
      {plan.unrecorded && <Notice tone="warn">{s.unrecorded}</Notice>}
      {plan.one_source && <Notice tone="warn">{s.oneSource}</Notice>}
      {plan.sources_disagree && <Notice tone="warn">{s.sourcesDisagree}</Notice>}
      {plan.replaces > 0 && <Notice tone="info">{plan.replaces === 1 ? s.replacesOne : fill(s.replacesMany, { n: plan.replaces })}</Notice>}
      <p class="summary-note"><Icon name="lock" size={14} />{s.localSigning}</p>
      <p class="faint small">{move ? m().move.systemConfirm : s.systemConfirm}</p>
      {error && <Notice tone="bad">{error}</Notice>}
    </Modal>
  );
}

function V2ReviewRows({ view }: { view: V2PlanView }) {
  const s = m().send;
  return (
    <>
      <div><dt>{s.rowLeaves}</dt><dd>{Object.entries(view.leaves).map(([template, leaf]) => leaf && (
        <div key={template}>{fill(s.leafOf, { template, leaf: SIGNATURE_NAME[leaf], n: view.inputs.filter((input) => input.template === template).length })}</div>
      ))}</dd></div>
      {view.change_address && view.change_template && <div><dt>{s.rowChangeTo}</dt><dd>
        <Mono class="break">{view.change_address}</Mono>
        <div>{fill(s.changeTemplate, { template: view.change_template })}</div>
      </dd></div>}
    </>
  );
}

export function ResultPanel({ result, onAgain, onActivity, v2 = false }: {
  result: SendResult;
  onAgain: () => void;
  onActivity: () => void;
  v2?: boolean;
}) {
  const s = m().send;
  const r = result.result;
  const tone = r.kind === 'sent' ? 'good' : r.kind === 'unknown' ? 'warn' : 'bad';
  const title = r.kind === 'sent' ? s.sentTitle : r.kind === 'unknown' ? s.unknownTitle : r.kind === 'rejected' ? s.rejectedTitle : s.failedTitle;
  return (
    <section data-payment-result={r.kind} class={`card result result-${tone}`}>
      <div class="result-icon"><Icon name={tone === 'good' ? 'check' : 'alert'} size={28} /></div>
      <h2>{title}</h2>
      {r.kind === 'sent' && <p class="muted">{s.sentBody}</p>}
      {r.kind === 'unknown' && <p class="muted">{s.unknownBody}</p>}
      {r.kind === 'rejected' && <pre class="node-says">{r.reason}</pre>}
      {result.rebuild_error && <Notice tone="warn">{v2 ? fill(s.rebuildError, { reason: errorText(result.rebuild_error) }) : m().pq2.rebuildLater}</Notice>}
      {r.kind === 'failed' && <p class="muted">{errorText(r.error)}</p>}
      <div class="txid-box">
        <Mono title={result.txid}>{result.txid}</Mono>
        <CopyButton text={result.txid} />
        <Button kind="ghost" size="sm" icon="external" onClick={() => core.openPage('tx', result.txid)} title={m().common.explorer} />
      </div>
      <p class="faint small">{fill(s.signedIn, { ms: ms(result.sign_ms) })}</p>
      <div class="result-actions">
        <Button kind="secondary" icon="activity" onClick={onActivity}>{s.viewActivity}</Button>
        <Button kind="ghost" onClick={onAgain}>{s.another}</Button>
      </div>
    </section>
  );
}
